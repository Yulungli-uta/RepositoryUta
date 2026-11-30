namespace WsSeguUta.AuthSystem.API.Models.Entities;

/// <summary>Copia en BD de una cuenta del Active Directory local (auth.tbl_AdUsers). Nunca se borra: se marca IsDeletedInAd.</summary>
public class AdUser
{
    public Guid ObjectGuid { get; set; }
    public string? SamAccountName { get; set; }
    public string? UserPrincipalName { get; set; }
    public string? Mail { get; set; }
    /// <summary>Atributo employeeID del AD (cédula).</summary>
    public string? EmployeeIdNumber { get; set; }
    public string? DisplayName { get; set; }
    public string? GivenName { get; set; }
    public string? Surname { get; set; }
    public string? Title { get; set; }
    public string? Department { get; set; }
    public string DistinguishedName { get; set; } = "";
    public string? OrganizationalUnit { get; set; }
    /// <summary>Funcionario | Estudiante | Otro (según la OU).</summary>
    public string AccountType { get; set; } = "Otro";
    public int UserAccountControl { get; set; }
    public bool IsEnabled { get; set; }
    public bool IsLockedOut { get; set; }
    public DateTime? PasswordLastSetAt { get; set; }
    public DateTime? LastLogonAt { get; set; }
    public DateTime? AccountExpiresAt { get; set; }
    public DateTime? WhenCreatedAd { get; set; }
    public DateTime? WhenChangedAd { get; set; }
    public bool IsDeletedInAd { get; set; }
    public DateTime? DeletedDetectedAt { get; set; }
    public DateTime FirstSeenAt { get; set; }
    public DateTime LastSeenAt { get; set; }
    /// <summary>Última vez que cambió cualquier dato de la copia.</summary>
    public DateTime LastChangedAt { get; set; }
    /// <summary>Última vez que cambió su estado (habilitada/deshabilitada, bloqueada/desbloqueada, eliminada/reaparecida).</summary>
    public DateTime StatusChangedAt { get; set; }
    public string RowHash { get; set; } = "";
}

/// <summary>Una corrida de sincronización del AD hacia la BD (auth.tbl_AdSyncRuns).</summary>
public class AdSyncRun
{
    public long Id { get; set; }
    public string Mode { get; set; } = "Full";
    public string? TriggeredBy { get; set; }
    public DateTime StartedAt { get; set; }
    public DateTime? FinishedAt { get; set; }
    /// <summary>Running | Succeeded | Failed | Aborted | Interrupted.</summary>
    public string Status { get; set; } = "Running";
    public int ReadCount { get; set; }
    public int InsertedCount { get; set; }
    public int UpdatedCount { get; set; }
    public int UnchangedCount { get; set; }
    public int DeletedCount { get; set; }
    public int ReactivatedCount { get; set; }
    public string? ErrorMessage { get; set; }
}
