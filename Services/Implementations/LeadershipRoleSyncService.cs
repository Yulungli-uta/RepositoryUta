using Microsoft.EntityFrameworkCore;
using WsSeguUta.AuthSystem.API.Data;
using WsSeguUta.AuthSystem.API.Models.DTOs;
using WsSeguUta.AuthSystem.API.Models.Entities;
using WsSeguUta.AuthSystem.API.Services.Interfaces;

namespace WsSeguUta.AuthSystem.API.Services.Implementations;

/// <summary>
/// Sincroniza el rol R_JEFE_INMEDIATO con las jefaturas de HR. No usa caché de roles: los roles
/// se leen de la BD en cada emisión/validación de token, por lo que no hay nada que invalidar.
/// </summary>
public class LeadershipRoleSyncService : ILeadershipRoleSyncService
{
    /// <summary>Nombre del rol (se resuelve por nombre, nunca por Id).</summary>
    public const string RoleName = "R_JEFE_INMEDIATO";

    /// <summary>Actor y origen de las asignaciones creadas por esta sincronización.</summary>
    public const string Actor = "HR_LEADERSHIP_SYNC";

    private const int ReasonMaxLength = 300;

    private readonly AuthDbContext _db;
    private readonly IAuditService _audit;
    private readonly IAppClock _clock;
    private readonly ILogger<LeadershipRoleSyncService> _logger;

    public LeadershipRoleSyncService(AuthDbContext db, IAuditService audit, IAppClock clock, ILogger<LeadershipRoleSyncService> logger)
    {
        _db = db;
        _audit = audit;
        _clock = clock;
        _logger = logger;
    }

    /// <inheritdoc/>
    public async Task<LeadershipRoleSyncResult> SyncAsync(IReadOnlyList<LeadershipRoleSyncItem> items, CancellationToken ct = default)
    {
        var roleId = await _db.Roles
            .Where(r => r.Name == RoleName && !r.IsDeleted && r.IsActive)
            .Select(r => (int?)r.Id)
            .FirstOrDefaultAsync(ct)
            ?? throw new InvalidOperationException($"El rol {RoleName} no existe o está inactivo.");

        var now = _clock.Now;
        var skipped = new List<LeadershipRoleSyncSkipped>();
        var granted = 0;
        var revoked = 0;

        // Cuentas vinculadas a cada empleado en una sola consulta (incluye vínculos inactivos).
        var employeeIds = items.Select(i => i.EmployeeId).Distinct().ToList();
        var links = await _db.UserEmployees
            .Where(ue => ue.HrEmployeeId != null && employeeIds.Contains(ue.HrEmployeeId.Value))
            .Select(ue => new { EmployeeId = ue.HrEmployeeId!.Value, ue.UserId, ue.IsActive })
            .ToListAsync(ct);
        // Otorgar: solo vínculos activos. Revocar: todas las cuentas vinculadas, activas o no.
        var usersByEmployee = links
            .Where(l => l.IsActive)
            .GroupBy(l => l.EmployeeId)
            .ToDictionary(g => g.Key, g => g.Select(x => x.UserId).Distinct().ToList());
        var allUsersByEmployee = links
            .GroupBy(l => l.EmployeeId)
            .ToDictionary(g => g.Key, g => g.Select(x => x.UserId).Distinct().ToList());

        var userIds = links.Select(l => l.UserId).Distinct().ToList();
        var activeUsers = (await _db.Users
            .Where(u => userIds.Contains(u.Id) && u.IsActive && !u.IsDeleted)
            .Select(u => u.Id)
            .ToListAsync(ct)).ToHashSet();

        await using var tx = await _db.Database.BeginTransactionAsync(ct);
        try
        {
            foreach (var item in items)
            {
                if (!item.Grant)
                {
                    revoked += await RevokeAsync(item, allUsersByEmployee, roleId, now, skipped, ct);
                    continue;
                }

                if (!usersByEmployee.TryGetValue(item.EmployeeId, out var candidates))
                {
                    skipped.Add(new(item.EmployeeId, "empleado sin cuenta de usuario vinculada"));
                    continue;
                }
                if (candidates.Count > 1)
                {
                    skipped.Add(new(item.EmployeeId, "empleado vinculado a más de una cuenta"));
                    continue;
                }

                var userId = candidates[0];
                var reason = Truncate(item.Reason);
                var row = await _db.UserRoles.FirstOrDefaultAsync(x => x.UserId == userId && x.RoleId == roleId, ct);
                var isActive = row is not null && !row.IsDeleted && (row.ExpiresAt is null || row.ExpiresAt > now);

                if (!activeUsers.Contains(userId))
                {
                    skipped.Add(new(item.EmployeeId, "cuenta de usuario inactiva o eliminada"));
                    continue;
                }
                if (item.ExpiresAt is not null && item.ExpiresAt <= now)
                {
                    skipped.Add(new(item.EmployeeId, "vencimiento en el pasado"));
                    continue;
                }

                // Solo se tocan filas creadas por esta sincronización; una revocación manual debe respetarse.
                if (row is not null && (row.AssignedVia != Actor || row.AssignedBy != Actor))
                {
                    skipped.Add(new(item.EmployeeId,
                        row.IsDeleted ? "revocación manual existente" : "asignación manual existente"));
                    continue;
                }

                // Fila de la sincronización revocada a mano por un administrador: la revocación manual manda.
                if (row is not null && row.IsDeleted)
                {
                    var lastChange = await _db.RoleChangeHistory.AsNoTracking()
                        .Where(h => h.UserId == userId && h.RoleId == roleId)
                        .OrderByDescending(h => h.Id)
                        .Select(h => new { h.ChangeType, h.ChangedBy })
                        .FirstOrDefaultAsync(ct);
                    if (lastChange is not null && lastChange.ChangeType == "Revoked" && lastChange.ChangedBy != Actor)
                    {
                        skipped.Add(new(item.EmployeeId, "revocación manual existente"));
                        continue;
                    }
                }

                // Sin cambios reales: no se escribe nada.
                if (isActive && row!.ExpiresAt == item.ExpiresAt && row.Reason == reason)
                    continue;

                if (isActive)
                {
                    row!.ExpiresAt = item.ExpiresAt;
                    row.Reason = reason;
                }
                else if (row is not null)
                {
                    // (UserId, RoleId) es la clave primaria: se reactiva la fila inactiva.
                    row.IsDeleted = false;
                    row.AssignedAt = now;
                    row.ExpiresAt = item.ExpiresAt;
                    row.AssignedBy = Actor;
                    row.Reason = reason;
                    row.AssignedVia = Actor;
                }
                else
                {
                    _db.UserRoles.Add(new UserRole
                    {
                        UserId = userId,
                        RoleId = roleId,
                        AssignedAt = now,
                        ExpiresAt = item.ExpiresAt,
                        AssignedBy = Actor,
                        Reason = reason,
                        IsDeleted = false,
                        AssignedVia = Actor,
                    });
                }

                _db.RoleChangeHistory.Add(new RoleChangeHistory
                {
                    UserId = userId,
                    RoleId = roleId,
                    ChangeType = "Assigned",
                    ChangedBy = Actor,
                    ChangeReason = reason,
                    NewValue = roleId.ToString(),
                    EffectiveFrom = now,
                    EffectiveTo = item.ExpiresAt,
                    ChangeDateTime = now,
                    ApprovalRequired = false,
                });
                await _db.SaveChangesAsync(ct);

                await _audit.LogAsync(
                    action: "RoleAssigned",
                    module: "UserRoles",
                    entityId: roleId.ToString(),
                    newValues: $"UserId={userId}; ExpiresAt={item.ExpiresAt}; Reason={reason}; AssignedBy={Actor}",
                    userId: userId);
                granted++;
            }

            await tx.CommitAsync(ct);
        }
        catch (Exception ex)
        {
            await tx.RollbackAsync(CancellationToken.None);
            _logger.LogError(ex, "Falló la sincronización de roles de jefatura; se revirtió la transacción.");
            throw;
        }

        return new LeadershipRoleSyncResult(granted, revoked, skipped);
    }

    /// <summary>Revoca el rol asignado por la sincronización en todas las cuentas vinculadas al empleado.</summary>
    private async Task<int> RevokeAsync(
        LeadershipRoleSyncItem item,
        Dictionary<int, List<Guid>> allUsersByEmployee,
        int roleId,
        DateTime now,
        List<LeadershipRoleSyncSkipped> skipped,
        CancellationToken ct)
    {
        if (!allUsersByEmployee.TryGetValue(item.EmployeeId, out var userIds))
        {
            skipped.Add(new(item.EmployeeId, "empleado sin cuenta de usuario vinculada"));
            return 0;
        }

        var reason = Truncate(item.Reason);
        var count = 0;
        var manual = false;
        foreach (var userId in userIds)
        {
            var row = await _db.UserRoles.FirstOrDefaultAsync(x => x.UserId == userId && x.RoleId == roleId, ct);
            if (row is null || row.IsDeleted) continue;
            if (row.AssignedVia != Actor)
            {
                manual = true;
                continue;
            }

            row.IsDeleted = true;
            _db.RoleChangeHistory.Add(new RoleChangeHistory
            {
                UserId = userId,
                RoleId = roleId,
                ChangeType = "Revoked",
                ChangedBy = Actor,
                ChangeReason = reason,
                PreviousValue = roleId.ToString(),
                EffectiveFrom = now,
                ChangeDateTime = now,
                ApprovalRequired = false,
            });
            await _db.SaveChangesAsync(ct);

            await _audit.LogAsync(
                action: "RoleUnassigned",
                module: "UserRoles",
                entityId: roleId.ToString(),
                oldValues: $"UserId={userId}; RemovedBy={Actor}",
                userId: userId);
            count++;
        }

        if (count == 0)
            skipped.Add(new(item.EmployeeId, manual ? "asignación manual existente" : "sin asignación activa que revocar"));
        return count;
    }

    private static string? Truncate(string? value) =>
        value is null ? null : (value.Length <= ReasonMaxLength ? value : value[..ReasonMaxLength]);
}
