using WsSeguUta.AuthSystem.API.Models.DTOs;

namespace WsSeguUta.AuthSystem.API.Services.Interfaces;

/// <summary>Datos de la sesión que ya está activa (se muestran al usuario en el aviso de sesión única).</summary>
public record ActiveSessionInfo(string? DeviceInfo, string? IpAddress, DateTime StartedAt, DateTime? LastActivityAt);

/// <summary>Resultado de evaluar la política de sesión única para un inicio de sesión.</summary>
/// <param name="Applies">true si el modo está activo y el usuario no está exento.</param>
/// <param name="Other">Sesión viva de otro navegador/dispositivo, si existe (motivo del aviso).</param>
public record SingleSessionCheck(bool Applies, ActiveSessionInfo? Other, Guid? UserId = null, Guid? SessionId = null);

/// <summary>El usuario ya tiene otra sesión activa y debe confirmar que se cierre (HTTP 409 SESSION_ALREADY_ACTIVE).</summary>
public sealed class SessionConflictException : Exception
{
    public ActiveSessionInfo Info { get; }
    public SessionConflictException(ActiveSessionInfo info) : base("SESSION_ALREADY_ACTIVE") => Info = info;
}

/// <summary>
/// Política de sesión única por usuario. Se controla con el parámetro HR.tbl_Parameters.SINGLE_SESSION_MODE
/// (ON/OFF, por defecto OFF): con OFF no hace nada y el comportamiento es el de siempre.
/// </summary>
public interface ISingleSessionPolicy
{
    /// <summary>Evalúa un inicio de sesión local, antes de crear la sesión nueva.</summary>
    Task<SingleSessionCheck> EvaluateAsync(Guid userId, string email, string? browserId, CancellationToken ct = default);

    /// <summary>Evalúa tokens ya emitidos (flujo Office 365): la sesión nueva se identifica por el claim "sid".</summary>
    Task<SingleSessionCheck> EvaluateIssuedAsync(TokenPair pair, string? browserId, CancellationToken ct = default);

    /// <summary>Cierra las demás sesiones activas del usuario (las vivas se notifican por WebSocket).</summary>
    Task EnforceAsync(Guid userId, string? browserId, Guid keepSessionId, CancellationToken ct = default);

    /// <summary>
    /// Descarta una sesión recién emitida que nunca llegó al navegador: el usuario canceló el aviso
    /// (<paramref name="revokedBy"/> = "User") o abandonó la entrega hasta que venció ("DeliveryExpired").
    /// Devuelve true si la sesión seguía activa y quedó descartada.
    /// </summary>
    Task<bool> DiscardAsync(Guid sessionId, CancellationToken ct = default, string revokedBy = "User");
}
