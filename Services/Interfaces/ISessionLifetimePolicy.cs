namespace WsSeguUta.AuthSystem.API.Services.Interfaces;

/// <summary>
/// Política de duración de la sesión: inactividad máxima entre renovaciones y vigencia absoluta desde el inicio de sesión.
/// Valores en auth.tbl_AppParams (Session:IdleTimeoutMinutes, Session:MaxLifetimeMinutes).
/// </summary>
public interface ISessionLifetimePolicy
{
    /// <summary>Minutos máximos entre renovaciones; si se superan, la sesión se considera abandonada.</summary>
    Task<TimeSpan> GetIdleTimeoutAsync();

    /// <summary>Vencimiento absoluto de una sesión que empieza en <paramref name="start"/>.</summary>
    Task<DateTime> GetSessionExpiryAsync(DateTime start);
}
