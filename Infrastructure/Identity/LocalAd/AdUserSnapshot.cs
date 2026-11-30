namespace WsSeguUta.AuthSystem.API.Infrastructure.Identity.LocalAd
{
    /// <summary>
    /// Una cuenta del Active Directory tal como la devuelve LDAP. Las fechas vienen en UTC (así las guarda el AD);
    /// quien las persiste las convierte a hora de Ecuador.
    /// </summary>
    public sealed record AdUserSnapshot(
        Guid ObjectGuid,
        string? SamAccountName,
        string? UserPrincipalName,
        string? Mail,
        string? EmployeeIdNumber,
        string? DisplayName,
        string? GivenName,
        string? Surname,
        string? Title,
        string? Department,
        string DistinguishedName,
        int UserAccountControl,
        bool IsLockedOut,
        DateTime? PasswordLastSetUtc,
        DateTime? LastLogonUtc,
        DateTime? AccountExpiresUtc,
        DateTime? WhenCreatedUtc,
        DateTime? WhenChangedUtc)
    {
        /// <summary>Cuenta habilitada: el bit ACCOUNTDISABLE (0x2) de userAccountControl está apagado.</summary>
        public bool IsEnabled => (UserAccountControl & 0x2) == 0;
    }

    /// <summary>Lee del AD todas las cuentas de usuario (con paginación LDAP) para copiarlas a la BD.</summary>
    public interface ILocalAdSnapshotReader
    {
        /// <summary>Devuelve todas las cuentas de usuario del AD, habilitadas o no. Lanza si el AD no responde.</summary>
        IReadOnlyList<AdUserSnapshot> ReadAllUsers(CancellationToken ct = default);

        /// <summary>Busca cuentas por correo, UPN, usuario (sAMAccountName) o cédula (employeeID). Normalmente devuelve 0 o 1.</summary>
        IReadOnlyList<AdUserSnapshot> FindUsers(string identifier, CancellationToken ct = default);    }
}
