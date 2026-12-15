using System.IdentityModel.Tokens.Jwt;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using WsSeguUta.AuthSystem.API.Data;
using WsSeguUta.AuthSystem.API.Models.DTOs;
using WsSeguUta.AuthSystem.API.Services.Interfaces;

namespace WsSeguUta.AuthSystem.API.Services.Implementations;

/// <inheritdoc cref="ISingleSessionPolicy"/>
public class SingleSessionPolicy : ISingleSessionPolicy
{
    private const string ModeParam = "SINGLE_SESSION_MODE";
    private const string ExemptParam = "SINGLE_SESSION_EXEMPT_EMAILS";
    private const string StaleParam = "SINGLE_SESSION_STALE_MINUTES";
    private const int DefaultStaleMinutes = 120;
    private static readonly TimeSpan ParamCacheTtl = TimeSpan.FromSeconds(60);

    private readonly AuthDbContext _db;
    private readonly IMemoryCache _cache;
    private readonly ISessionManagementService _sessions;
    private readonly IAppClock _clock;
    private readonly ILogger<SingleSessionPolicy> _logger;

    public SingleSessionPolicy(AuthDbContext db, IMemoryCache cache, ISessionManagementService sessions,
        IAppClock clock, ILogger<SingleSessionPolicy> logger)
    {
        _db = db; _cache = cache; _sessions = sessions; _clock = clock; _logger = logger;
    }

    /// <summary>Lee un parámetro de HR.tbl_Parameters con caché corta. Cualquier fallo → null (la política queda apagada).</summary>
    private async Task<string?> GetParamAsync(string name, CancellationToken ct)
    {
        var key = "singlesession:param:" + name;
        if (_cache.TryGetValue(key, out string? cached)) return cached;
        string? value = null;
        try
        {
            value = (await _db.Database
                .SqlQuery<string>($"SELECT TOP 1 CAST(Pvalues AS nvarchar(4000)) AS Value FROM HR.tbl_Parameters WHERE name = {name} AND IsActive = 1")
                .ToListAsync(ct)).FirstOrDefault();
        }
        catch (Exception ex)
        {
            // Sin acceso al parámetro la política NO se aplica: nunca debe impedir un inicio de sesión.
            _logger.LogWarning(ex, "No se pudo leer el parámetro {Param}; sesión única desactivada para esta evaluación.", name);
        }
        _cache.Set(key, value, ParamCacheTtl);
        return value;
    }

    private async Task<bool> AppliesAsync(string? email, CancellationToken ct)
    {
        var mode = await GetParamAsync(ModeParam, ct);
        if (!string.Equals(mode?.Trim(), "ON", StringComparison.OrdinalIgnoreCase)) return false;

        var exempt = await GetParamAsync(ExemptParam, ct);
        if (!string.IsNullOrWhiteSpace(exempt) && !string.IsNullOrWhiteSpace(email))
        {
            var list = exempt.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (list.Contains(email.Trim(), StringComparer.OrdinalIgnoreCase)) return false;
        }
        return true;
    }

    public async Task<SingleSessionCheck> EvaluateAsync(Guid userId, string email, string? browserId, CancellationToken ct = default)
    {
        try
        {
            if (!await AppliesAsync(email, ct)) return new SingleSessionCheck(false, null, userId);
            var other = await FindLiveOtherAsync(userId, browserId, null, ct);
            return new SingleSessionCheck(true, other, userId);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Fallo evaluando la sesión única. UserId: {UserId}; se permite el inicio de sesión.", userId);
            return new SingleSessionCheck(false, null, userId);
        }
    }

    public async Task<SingleSessionCheck> EvaluateIssuedAsync(TokenPair pair, string? browserId, CancellationToken ct = default)
    {
        try
        {
            var jwt = new JwtSecurityTokenHandler().ReadJwtToken(pair.AccessToken);
            if (!Guid.TryParse(jwt.Claims.FirstOrDefault(c => c.Type == "sid")?.Value, out var sid))
                return new SingleSessionCheck(false, null);
            var sess = await _db.UserSessions.AsNoTracking().FirstOrDefaultAsync(s => s.SessionId == sid, ct);
            if (sess is null) return new SingleSessionCheck(false, null);
            var email = await _db.Users.AsNoTracking().Where(u => u.Id == sess.UserId).Select(u => u.Email).FirstOrDefaultAsync(ct);

            if (!await AppliesAsync(email, ct)) return new SingleSessionCheck(false, null, sess.UserId, sid);
            var other = await FindLiveOtherAsync(sess.UserId, browserId ?? sess.BrowserId, sid, ct);
            return new SingleSessionCheck(true, other, sess.UserId, sid);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Fallo evaluando la sesión única de tokens emitidos; se permite la entrega.");
            return new SingleSessionCheck(false, null);
        }
    }

    /// <summary>Sesión viva de otro navegador: activa, vigente y con actividad reciente (acota falsos avisos de sesiones abandonadas).</summary>
    private async Task<ActiveSessionInfo?> FindLiveOtherAsync(Guid userId, string? browserId, Guid? exceptSessionId, CancellationToken ct)
    {
        var staleMinutes = int.TryParse((await GetParamAsync(StaleParam, ct))?.Trim(), out var m) && m > 0 ? m : DefaultStaleMinutes;
        var now = _clock.Now;
        var since = now.AddMinutes(-staleMinutes);
        var q = _db.UserSessions.AsNoTracking()
            .Where(s => s.UserId == userId && s.IsActive && s.ExpiresAt > now
                        && (s.LastActivityAt ?? s.CreatedAt) >= since);
        if (exceptSessionId.HasValue) q = q.Where(s => s.SessionId != exceptSessionId.Value);
        if (!string.IsNullOrWhiteSpace(browserId)) q = q.Where(s => s.BrowserId != browserId);

        var s = await q.OrderByDescending(x => x.LastActivityAt ?? x.CreatedAt).FirstOrDefaultAsync(ct);
        return s is null ? null : new ActiveSessionInfo(s.DeviceInfo, s.IpAddress, s.CreatedAt, s.LastActivityAt);
    }

    public async Task EnforceAsync(Guid userId, string? browserId, Guid keepSessionId, CancellationToken ct = default)
    {
        try
        {
            var now = _clock.Now;
            var q = _db.UserSessions.AsNoTracking()
                .Where(s => s.UserId == userId && s.IsActive && s.SessionId != keepSessionId);
            // El mismo navegador ya lo cierra el reemplazo normal; notificarlo desconectaría la pestaña que acaba de entrar.
            if (!string.IsNullOrWhiteSpace(browserId)) q = q.Where(s => s.BrowserId != browserId);
            var ids = await q.Select(s => s.SessionId).ToListAsync(ct);
            foreach (var id in ids)
            {
                try { await _sessions.RevokeSessionAsync(id, "SingleSession", ct, "Se inició sesión en otro dispositivo"); }
                catch (Exception ex) { _logger.LogWarning(ex, "No se pudo cerrar la sesión {SessionId} por sesión única.", id); }
            }
            if (ids.Count > 0)
                _logger.LogInformation("Sesión única: {Count} sesión(es) cerradas. UserId: {UserId}", ids.Count, userId);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Fallo cerrando las demás sesiones por sesión única. UserId: {UserId}", userId);
        }
    }

    public async Task<bool> DiscardAsync(Guid sessionId, CancellationToken ct = default, string revokedBy = "User")
    {
        try
        {
            var rows = await _db.UserSessions
                .Where(s => s.SessionId == sessionId && s.IsActive)
                .ExecuteUpdateAsync(set => set
                    .SetProperty(s => s.IsActive, false)
                    .SetProperty(s => s.Status, "Cancelled")
                    .SetProperty(s => s.RevokedAt, _clock.Now)
                    .SetProperty(s => s.RevokedBy, revokedBy), ct);
            return rows > 0;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "No se pudo descartar la sesión {SessionId}", sessionId);
            return false;
        }
    }
}
