using WsSeguUta.AuthSystem.API.Models.DTOs;
using WsSeguUta.AuthSystem.API.Models.Entities;

namespace WsSeguUta.AuthSystem.API.Services.Interfaces
{
    /// <summary>Ya hay una sincronización del AD en curso; no se permite lanzar otra al mismo tiempo.</summary>
    public sealed class AdSyncAlreadyRunningException : InvalidOperationException
    {
        public AdSyncAlreadyRunningException() : base("Ya hay una sincronización con el Active Directory en curso.") { }
    }

    /// <summary>Filtros del listado de la copia de usuarios del AD.</summary>
    public sealed record AdUsersQuery(
        int Page = 1,
        int PageSize = 20,
        string? Search = null,
        /// <summary>all | enabled | disabled | locked | deleted</summary>
        string? Status = null,
        /// <summary>Funcionario | Estudiante | Otro</summary>
        string? AccountType = null);

    /// <summary>Un usuario de la copia (sin datos sensibles).</summary>
    public sealed record AdUserItemDto(
        Guid ObjectGuid,
        string? SamAccountName,
        string? UserPrincipalName,
        string? Mail,
        string? EmployeeIdNumber,
        string? DisplayName,
        string? Title,
        string? Department,
        string? OrganizationalUnit,
        string AccountType,
        bool IsEnabled,
        bool IsLockedOut,
        bool IsDeletedInAd,
        DateTime? AccountExpiresAt,
        DateTime? LastLogonAt,
        DateTime StatusChangedAt,
        DateTime LastSeenAt);

    /// <summary>Estado de la sincronización: la corrida en curso (o la más reciente) y cuándo fue la última correcta.</summary>
    public sealed record AdSyncStatusDto(AdSyncRun? Latest, DateTime? LastSuccessAt);

    /// <summary>
    /// Copia en BD de los usuarios del Active Directory (auth.tbl_AdUsers) con su último estado.
    /// Es un servicio independiente de HTTP: lo usa el botón de la pantalla (<see cref="StartAsync"/>) y lo usará la tarea
    /// diaria (<see cref="RunAsync"/>), con el mismo código y el mismo bloqueo para que nunca corran dos a la vez.
    /// </summary>
    public interface IAdUsersSyncService
    {
        /// <summary>Registra la corrida y la ejecuta en segundo plano. Lanza <see cref="AdSyncAlreadyRunningException"/> si ya hay una.</summary>
        Task<AdSyncRun> StartAsync(string triggeredBy, CancellationToken ct = default);

        /// <summary>Registra la corrida y espera a que termine. Pensado para la tarea diaria.</summary>
        Task<AdSyncRun> RunAsync(string triggeredBy, CancellationToken ct = default);

        /// <summary>Ejecuta una corrida ya registrada con <see cref="StartAsync"/> (uso interno del segundo plano).</summary>
        Task ExecuteRunAsync(long runId, CancellationToken ct = default);

        /// <summary>
        /// Copia a la BD UNA sola cuenta del AD (correo, UPN, usuario o cédula). Sirve para probar antes de la corrida completa.
        /// Lanza <see cref="KeyNotFoundException"/> si no existe e <see cref="InvalidOperationException"/> si hay más de una coincidencia.
        /// </summary>
        Task<AdUserItemDto> SyncUserAsync(string identifier, string triggeredBy, CancellationToken ct = default);

        Task<AdSyncStatusDto> GetStatusAsync(CancellationToken ct = default);

        Task<PagedResult<AdUserItemDto>> ListAsync(AdUsersQuery query, CancellationToken ct = default);
    }
}
