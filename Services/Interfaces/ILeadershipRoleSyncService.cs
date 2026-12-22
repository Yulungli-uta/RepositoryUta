using WsSeguUta.AuthSystem.API.Models.DTOs;

namespace WsSeguUta.AuthSystem.API.Services.Interfaces;

/// <summary>
/// Mantiene el rol R_JEFE_INMEDIATO alineado con las jefaturas de HR (llamado por un proceso nocturno sin token de usuario).
/// </summary>
public interface ILeadershipRoleSyncService
{
    /// <summary>
    /// Aplica los cambios en una sola transacción. Solo crea, actualiza o revoca asignaciones marcadas
    /// con AssignedVia = HR_LEADERSHIP_SYNC; las asignaciones manuales no se tocan.
    /// </summary>
    /// <exception cref="InvalidOperationException">El rol R_JEFE_INMEDIATO no existe o está inactivo.</exception>
    Task<LeadershipRoleSyncResult> SyncAsync(IReadOnlyList<LeadershipRoleSyncItem> items, CancellationToken ct = default);
}
