using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using WsSeguUta.AuthSystem.API.Data;
using WsSeguUta.AuthSystem.API.Infrastructure.Identity.LocalAd;
using WsSeguUta.AuthSystem.API.Models.DTOs;
using WsSeguUta.AuthSystem.API.Models.Entities;
using WsSeguUta.AuthSystem.API.Services.Interfaces;

namespace WsSeguUta.AuthSystem.API.Services.Implementations
{
    /// <summary>
    /// Copia en BD de los usuarios del Active Directory. Lee el AD completo (paginado), compara con auth.tbl_AdUsers y solo
    /// escribe lo que cambió (hash por fila). Nunca borra: las cuentas que desaparecen del AD se marcan IsDeletedInAd.
    /// Protecciones: si el AD devuelve 0 cuentas o iba a marcar demasiadas como eliminadas, se detiene sin cambiar nada;
    /// un bloqueo de aplicación (sp_getapplock) impide dos ejecuciones simultáneas aunque haya varias instancias.
    /// Configuración opcional: AdSync:MaxDeleteRatio (0.05), AdSync:StaleRunMinutes (120).
    /// </summary>
    public sealed class AdUsersSyncService : IAdUsersSyncService
    {
        private const int WriteBatchSize = 500;
        private const int UpdateChunkSize = 1000;
        private const int MinUsersForDeleteThreshold = 100;
        private const string LockResource = "AdUsersSync";

        private readonly AuthDbContext _db;
        private readonly ILocalAdSnapshotReader _reader;
        private readonly IAppClock _clock;
        private readonly IConfiguration _cfg;
        private readonly LocalAdOptions _adOptions;
        private readonly IServiceScopeFactory _scopes;
        private readonly IHostApplicationLifetime _lifetime;
        private readonly ILogger<AdUsersSyncService> _logger;

        public AdUsersSyncService(
            AuthDbContext db,
            ILocalAdSnapshotReader reader,
            IAppClock clock,
            IConfiguration cfg,
            IOptions<LocalAdOptions> adOptions,
            IServiceScopeFactory scopes,
            IHostApplicationLifetime lifetime,
            ILogger<AdUsersSyncService> logger)
        {
            _db = db;
            _reader = reader;
            _clock = clock;
            _cfg = cfg;
            _adOptions = adOptions.Value;
            _scopes = scopes;
            _lifetime = lifetime;
            _logger = logger;
        }

        public async Task<AdSyncRun> StartAsync(string triggeredBy, CancellationToken ct = default)
        {
            var run = await CreateRunAsync(triggeredBy, ct);
            var runId = run.Id;
            var stopping = _lifetime.ApplicationStopping;

            // Segundo plano con su propio alcance: el del request termina apenas se responde.
            _ = Task.Run(async () =>
            {
                try
                {
                    using var scope = _scopes.CreateScope();
                    var service = scope.ServiceProvider.GetRequiredService<IAdUsersSyncService>();
                    await service.ExecuteRunAsync(runId, stopping);
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Falló la sincronización del AD en segundo plano (corrida {RunId})", runId);
                }
            }, CancellationToken.None);

            return run;
        }

        public async Task<AdSyncRun> RunAsync(string triggeredBy, CancellationToken ct = default)
        {
            var run = await CreateRunAsync(triggeredBy, ct);
            await ExecuteRunAsync(run.Id, ct);
            return await _db.AdSyncRuns.AsNoTracking().FirstAsync(r => r.Id == run.Id, ct);
        }

        private async Task<AdSyncRun> CreateRunAsync(string triggeredBy, CancellationToken ct)
        {
            var now = _clock.Now;
            var staleMinutes = Math.Max(10, _cfg.GetValue("AdSync:StaleRunMinutes", 120));
            var staleCutoff = now.AddMinutes(-staleMinutes);

            // Una corrida que quedó en "Running" mucho tiempo (el servicio se reinició a mitad) no debe bloquear las siguientes.
            await _db.AdSyncRuns
                .Where(r => r.Status == "Running" && r.StartedAt < staleCutoff)
                .ExecuteUpdateAsync(set => set
                    .SetProperty(r => r.Status, "Interrupted")
                    .SetProperty(r => r.FinishedAt, now)
                    .SetProperty(r => r.ErrorMessage, "La corrida quedó sin terminar (el servicio se reinició o falló)."), ct);

            if (await _db.AdSyncRuns.AnyAsync(r => r.Status == "Running", ct))
                throw new AdSyncAlreadyRunningException();

            var run = new AdSyncRun { Mode = "Full", TriggeredBy = Trunc(triggeredBy, 320), StartedAt = now, Status = "Running" };
            _db.AdSyncRuns.Add(run);
            await _db.SaveChangesAsync(ct);
            return run;
        }

        public async Task ExecuteRunAsync(long runId, CancellationToken ct = default)
        {
            var run = await _db.AdSyncRuns.FirstOrDefaultAsync(r => r.Id == runId, ct)
                ?? throw new KeyNotFoundException($"No existe la corrida {runId}.");

            await using var lockConnection = new SqlConnection(_db.Database.GetConnectionString());
            try
            {
                await lockConnection.OpenAsync(ct);
                if (!await TryAcquireLockAsync(lockConnection, ct))
                {
                    await FinishAsync(run, "Aborted", "Ya hay otra sincronización en curso.", ct);
                    return;
                }

                await SynchronizeAsync(run, ct);
            }
            catch (OperationCanceledException)
            {
                await FinishAsync(run, "Interrupted", "La sincronización se interrumpió porque el servicio se detuvo.", CancellationToken.None);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Falló la sincronización del AD (corrida {RunId})", runId);
                _db.ChangeTracker.Clear();
                await FinishAsync(run, "Failed", Trunc($"{ex.GetType().Name}: {ex.Message}", 1000), CancellationToken.None);
            }
            // El bloqueo de sesión se libera al cerrar la conexión (DisposeAsync).
        }

        private async Task SynchronizeAsync(AdSyncRun run, CancellationToken ct)
        {
            var now = _clock.Now;

            var snapshots = (await Task.Run(() => _reader.ReadAllUsers(ct), ct))
                .GroupBy(s => s.ObjectGuid).Select(g => g.First()).ToList();
            run.ReadCount = snapshots.Count;

            if (snapshots.Count == 0)
            {
                await FinishAsync(run, "Failed", "El Active Directory no devolvió ninguna cuenta; no se cambió nada.", ct);
                return;
            }

            var existing = await _db.AdUsers.AsNoTracking()
                .Select(u => new ExistingRow(u.ObjectGuid, u.RowHash, u.IsDeletedInAd))
                .ToDictionaryAsync(x => x.Guid, ct);

            var typeRoots = AccountTypeRoots();
            var toInsert = new List<(AdUserSnapshot S, string Hash)>();
            var toUpdate = new List<(AdUserSnapshot S, string Hash)>();
            var unchanged = new List<Guid>();
            var seen = new HashSet<Guid>();

            foreach (var snapshot in snapshots)
            {
                seen.Add(snapshot.ObjectGuid);
                var hash = ComputeHash(snapshot);
                if (!existing.TryGetValue(snapshot.ObjectGuid, out var current)) toInsert.Add((snapshot, hash));
                else if (current.IsDeleted || !string.Equals(current.Hash, hash, StringComparison.Ordinal)) toUpdate.Add((snapshot, hash));
                else unchanged.Add(snapshot.ObjectGuid);
            }

            var missing = existing.Values.Where(x => !x.IsDeleted && !seen.Contains(x.Guid)).Select(x => x.Guid).ToList();
            var activeInDb = existing.Values.Count(x => !x.IsDeleted);
            var maxRatio = _cfg.GetValue("AdSync:MaxDeleteRatio", 0.05);
            if (activeInDb >= MinUsersForDeleteThreshold && missing.Count > activeInDb * maxRatio)
            {
                await FinishAsync(run, "Aborted",
                    $"Se detuvo por seguridad: {missing.Count} de {activeInDb} cuentas dejarían de estar en el AD (más del {maxRatio:P0}). No se cambió nada.", ct);
                return;
            }

            var reactivated = 0;
            var inserted = 0;
            var updated = 0;

            foreach (var batch in toInsert.Chunk(WriteBatchSize))
            {
                foreach (var (s, hash) in batch)
                {
                    var user = new AdUser { ObjectGuid = s.ObjectGuid, FirstSeenAt = now };
                    Fill(user, s, hash, now, typeRoots);
                    user.StatusChangedAt = now;
                    _db.AdUsers.Add(user);
                }
                await _db.SaveChangesAsync(ct);
                _db.ChangeTracker.Clear();
                inserted += batch.Length;
            }

            foreach (var batch in toUpdate.Chunk(WriteBatchSize))
            {
                var ids = batch.Select(b => b.S.ObjectGuid).ToList();
                var tracked = await _db.AdUsers.Where(u => ids.Contains(u.ObjectGuid)).ToDictionaryAsync(u => u.ObjectGuid, ct);
                foreach (var (s, hash) in batch)
                {
                    if (!tracked.TryGetValue(s.ObjectGuid, out var user)) continue;
                    var stateBefore = (user.IsEnabled, user.IsLockedOut, user.IsDeletedInAd, user.OrganizationalUnit);
                    var wasDeleted = user.IsDeletedInAd;
                    Fill(user, s, hash, now, typeRoots);
                    if (wasDeleted) reactivated++;
                    // "Estado" = habilitada, bloqueada, eliminada del AD y la OU (mover a Inactivos es un cambio de estado).
                    if (stateBefore != (user.IsEnabled, user.IsLockedOut, user.IsDeletedInAd, user.OrganizationalUnit))
                        user.StatusChangedAt = now;
                }
                await _db.SaveChangesAsync(ct);
                _db.ChangeTracker.Clear();
                updated += batch.Length;
            }

            foreach (var chunk in unchanged.Chunk(UpdateChunkSize))
            {
                var ids = chunk.ToList();
                await _db.AdUsers.Where(u => ids.Contains(u.ObjectGuid))
                    .ExecuteUpdateAsync(set => set.SetProperty(u => u.LastSeenAt, now), ct);
            }

            foreach (var chunk in missing.Chunk(UpdateChunkSize))
            {
                var ids = chunk.ToList();
                await _db.AdUsers.Where(u => ids.Contains(u.ObjectGuid))
                    .ExecuteUpdateAsync(set => set
                        .SetProperty(u => u.IsDeletedInAd, true)
                        .SetProperty(u => u.DeletedDetectedAt, now)
                        .SetProperty(u => u.StatusChangedAt, now)
                        .SetProperty(u => u.LastChangedAt, now), ct);
            }

            run.InsertedCount = inserted;
            run.UpdatedCount = updated;
            run.UnchangedCount = unchanged.Count;
            run.DeletedCount = missing.Count;
            run.ReactivatedCount = reactivated;
            await FinishAsync(run, "Succeeded", null, ct);

            _logger.LogInformation(
                "Sincronización del AD terminada: {Read} leídas, {Inserted} nuevas, {Updated} con cambios, {Unchanged} sin cambios, {Deleted} eliminadas, {Reactivated} reaparecidas",
                run.ReadCount, inserted, updated, unchanged.Count, missing.Count, reactivated);
        }

        public async Task<AdUserItemDto> SyncUserAsync(string identifier, string triggeredBy, CancellationToken ct = default)
        {
            if (string.IsNullOrWhiteSpace(identifier))
                throw new ArgumentException("Indique el correo, usuario o cédula de la cuenta.", nameof(identifier));

            var matches = await Task.Run(() => _reader.FindUsers(identifier, ct), ct);
            if (matches.Count == 0) throw new KeyNotFoundException("No se encontró esa cuenta en el Active Directory.");
            if (matches.Count > 1) throw new InvalidOperationException($"Hay {matches.Count} cuentas con ese dato; use el correo o el usuario exacto.");
            var snapshot = matches[0];

            // Mismo bloqueo que la corrida completa: no se escribe mientras ella corre (evita choques sobre la misma fila).
            await using var lockConnection = new SqlConnection(_db.Database.GetConnectionString());
            await lockConnection.OpenAsync(ct);
            if (!await TryAcquireLockAsync(lockConnection, ct)) throw new AdSyncAlreadyRunningException();

            var now = _clock.Now;
            var hash = ComputeHash(snapshot);
            var typeRoots = AccountTypeRoots();
            var user = await _db.AdUsers.FirstOrDefaultAsync(u => u.ObjectGuid == snapshot.ObjectGuid, ct);
            if (user is null)
            {
                user = new AdUser { ObjectGuid = snapshot.ObjectGuid, FirstSeenAt = now };
                Fill(user, snapshot, hash, now, typeRoots);
                user.StatusChangedAt = now;
                _db.AdUsers.Add(user);
            }
            else if (user.IsDeletedInAd || !string.Equals(user.RowHash, hash, StringComparison.Ordinal))
            {
                var stateBefore = (user.IsEnabled, user.IsLockedOut, user.IsDeletedInAd, user.OrganizationalUnit);
                Fill(user, snapshot, hash, now, typeRoots);
                if (stateBefore != (user.IsEnabled, user.IsLockedOut, user.IsDeletedInAd, user.OrganizationalUnit))
                    user.StatusChangedAt = now;
            }
            else
            {
                user.LastSeenAt = now;
            }
            await _db.SaveChangesAsync(ct);

            _logger.LogInformation("Cuenta del AD copiada individualmente por {Actor}: {Sam}", triggeredBy, snapshot.SamAccountName);
            return new AdUserItemDto(
                user.ObjectGuid, user.SamAccountName, user.UserPrincipalName, user.Mail, user.EmployeeIdNumber, user.DisplayName,
                user.Title, user.Department, user.OrganizationalUnit, user.AccountType, user.IsEnabled, user.IsLockedOut,
                user.IsDeletedInAd, user.AccountExpiresAt, user.LastLogonAt, user.StatusChangedAt, user.LastSeenAt);
        }

        public async Task<AdSyncStatusDto> GetStatusAsync(CancellationToken ct = default)
        {
            var latest = await _db.AdSyncRuns.AsNoTracking()
                .OrderByDescending(r => r.Status == "Running")
                .ThenByDescending(r => r.Id)
                .FirstOrDefaultAsync(ct);
            var lastSuccess = await _db.AdSyncRuns.AsNoTracking()
                .Where(r => r.Status == "Succeeded")
                .MaxAsync(r => r.FinishedAt, ct);
            return new AdSyncStatusDto(latest, lastSuccess);
        }

        public async Task<PagedResult<AdUserItemDto>> ListAsync(AdUsersQuery query, CancellationToken ct = default)
        {
            var page = Math.Max(1, query.Page);
            var pageSize = Math.Clamp(query.PageSize, 1, 200);

            IQueryable<AdUser> users = _db.AdUsers.AsNoTracking();

            users = (query.Status ?? "all").ToLowerInvariant() switch
            {
                "enabled" => users.Where(u => !u.IsDeletedInAd && u.IsEnabled),
                "disabled" => users.Where(u => !u.IsDeletedInAd && !u.IsEnabled),
                "locked" => users.Where(u => !u.IsDeletedInAd && u.IsLockedOut),
                "deleted" => users.Where(u => u.IsDeletedInAd),
                _ => users
            };

            if (!string.IsNullOrWhiteSpace(query.AccountType))
            {
                var type = query.AccountType.Trim();
                users = users.Where(u => u.AccountType == type);
            }

            if (!string.IsNullOrWhiteSpace(query.Search))
            {
                var term = query.Search.Trim();
                users = users.Where(u =>
                    (u.DisplayName != null && u.DisplayName.Contains(term)) ||
                    (u.Mail != null && u.Mail.Contains(term)) ||
                    (u.UserPrincipalName != null && u.UserPrincipalName.Contains(term)) ||
                    (u.SamAccountName != null && u.SamAccountName.Contains(term)) ||
                    (u.EmployeeIdNumber != null && u.EmployeeIdNumber.Contains(term)));
            }

            var total = await users.LongCountAsync(ct);
            var items = await users
                .OrderBy(u => u.DisplayName).ThenBy(u => u.ObjectGuid)
                .Skip((page - 1) * pageSize).Take(pageSize)
                .Select(u => new AdUserItemDto(
                    u.ObjectGuid, u.SamAccountName, u.UserPrincipalName, u.Mail, u.EmployeeIdNumber, u.DisplayName,
                    u.Title, u.Department, u.OrganizationalUnit, u.AccountType, u.IsEnabled, u.IsLockedOut, u.IsDeletedInAd,
                    u.AccountExpiresAt, u.LastLogonAt, u.StatusChangedAt, u.LastSeenAt))
                .ToListAsync(ct);

            return PagedResult<AdUserItemDto>.Create(items, page, pageSize, total);
        }

        // ── Helpers ────────────────────────────────────────────────────────────

        private async Task FinishAsync(AdSyncRun run, string status, string? message, CancellationToken ct)
        {
            run.Status = status;
            run.ErrorMessage = message is null ? null : Trunc(message, 1000);
            run.FinishedAt = _clock.Now;
            // Se persiste por ExecuteUpdate: no depende del estado del ChangeTracker (se limpia entre lotes).
            await _db.AdSyncRuns.Where(r => r.Id == run.Id).ExecuteUpdateAsync(set => set
                .SetProperty(r => r.Status, run.Status)
                .SetProperty(r => r.ErrorMessage, run.ErrorMessage)
                .SetProperty(r => r.FinishedAt, run.FinishedAt)
                .SetProperty(r => r.ReadCount, run.ReadCount)
                .SetProperty(r => r.InsertedCount, run.InsertedCount)
                .SetProperty(r => r.UpdatedCount, run.UpdatedCount)
                .SetProperty(r => r.UnchangedCount, run.UnchangedCount)
                .SetProperty(r => r.DeletedCount, run.DeletedCount)
                .SetProperty(r => r.ReactivatedCount, run.ReactivatedCount), ct);
        }

        private static async Task<bool> TryAcquireLockAsync(SqlConnection connection, CancellationToken ct)
        {
            await using var cmd = connection.CreateCommand();
            cmd.CommandText = "DECLARE @r INT; EXEC @r = sp_getapplock @Resource = @res, @LockMode = 'Exclusive', @LockOwner = 'Session', @LockTimeout = 0; SELECT @r;";
            cmd.Parameters.AddWithValue("@res", LockResource);
            var result = Convert.ToInt32(await cmd.ExecuteScalarAsync(ct));
            return result >= 0;
        }

        private void Fill(AdUser user, AdUserSnapshot s, string hash, DateTime now, IReadOnlyList<(string Root, string Type)> typeRoots)
        {
            user.SamAccountName = Trunc(s.SamAccountName, 64);
            user.UserPrincipalName = Trunc(s.UserPrincipalName, 320);
            user.Mail = Trunc(s.Mail, 320);
            user.EmployeeIdNumber = Trunc(s.EmployeeIdNumber, 32);
            user.DisplayName = Trunc(s.DisplayName, 256);
            user.GivenName = Trunc(s.GivenName, 128);
            user.Surname = Trunc(s.Surname, 128);
            user.Title = Trunc(s.Title, 256);
            user.Department = Trunc(s.Department, 256);
            user.DistinguishedName = Trunc(s.DistinguishedName, 1000) ?? "";
            user.OrganizationalUnit = Trunc(ParentDn(s.DistinguishedName), 1000);
            user.AccountType = ResolveAccountType(s.DistinguishedName, typeRoots);
            user.UserAccountControl = s.UserAccountControl;
            user.IsEnabled = s.IsEnabled;
            user.IsLockedOut = s.IsLockedOut;
            user.PasswordLastSetAt = ToLocal(s.PasswordLastSetUtc);
            user.LastLogonAt = ToLocal(s.LastLogonUtc);
            user.AccountExpiresAt = ToLocal(s.AccountExpiresUtc);
            user.WhenCreatedAd = ToLocal(s.WhenCreatedUtc);
            user.WhenChangedAd = ToLocal(s.WhenChangedUtc);
            user.IsDeletedInAd = false;
            user.DeletedDetectedAt = null;
            user.LastSeenAt = now;
            user.LastChangedAt = now;
            user.RowHash = hash;
        }

        /// <summary>Las fechas del AD son UTC; se guardan en hora de Ecuador (estándar de fecha y hora UTA).</summary>
        private DateTime? ToLocal(DateTime? utc) =>
            utc is null ? null : TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(utc.Value, DateTimeKind.Utc), _clock.Zone);

        private static string ComputeHash(AdUserSnapshot s)
        {
            static string D(DateTime? d) => d?.ToString("O", System.Globalization.CultureInfo.InvariantCulture) ?? "";
            var text = string.Join('\u001f',
                s.SamAccountName, s.UserPrincipalName, s.Mail, s.EmployeeIdNumber, s.DisplayName, s.GivenName, s.Surname,
                s.Title, s.Department, s.DistinguishedName, s.UserAccountControl, s.IsLockedOut ? "1" : "0",
                D(s.PasswordLastSetUtc), D(s.LastLogonUtc), D(s.AccountExpiresUtc), D(s.WhenCreatedUtc), D(s.WhenChangedUtc));
            return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text))).ToLowerInvariant();
        }

        /// <summary>Raíces de OU configuradas (ej. "OU=USUARIOS,DC=uta,..."): los usuarios dentro de ellas son Funcionario o Estudiante.</summary>
        private List<(string Root, string Type)> AccountTypeRoots()
        {
            var roots = new List<(string, string)>();
            void Add(string? ou, string type)
            {
                var root = ParentDn(ou);
                if (!string.IsNullOrWhiteSpace(root) && !roots.Any(r => r.Item1.Equals(root, StringComparison.OrdinalIgnoreCase)))
                    roots.Add((root, type));
            }
            Add(_adOptions.FuncionariosActivosOu, "Funcionario");
            Add(_adOptions.FuncionariosInactivosOu, "Funcionario");
            Add(_adOptions.EstudiantesActivosOu, "Estudiante");
            Add(_adOptions.EstudiantesInactivosOu, "Estudiante");
            return roots;
        }

        private static string ResolveAccountType(string dn, IReadOnlyList<(string Root, string Type)> roots)
        {
            foreach (var (root, type) in roots)
                if (dn.EndsWith("," + root, StringComparison.OrdinalIgnoreCase)) return type;
            return "Otro";
        }

        /// <summary>DN sin su primer componente (el CN): el contenedor donde vive el objeto. Respeta las comas escapadas (\,).</summary>
        private static string? ParentDn(string? dn)
        {
            if (string.IsNullOrWhiteSpace(dn)) return null;
            for (var i = 0; i < dn.Length; i++)
            {
                if (dn[i] == '\\') { i++; continue; }
                if (dn[i] == ',') return dn[(i + 1)..].Trim();
            }
            return null;
        }

        private static string? Trunc(string? value, int max) =>
            string.IsNullOrEmpty(value) ? value : (value.Length <= max ? value : value[..max]);

        private sealed record ExistingRow(Guid Guid, string Hash, bool IsDeleted);
    }
}
