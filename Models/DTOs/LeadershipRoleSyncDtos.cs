using System.Text.Json.Serialization;

namespace WsSeguUta.AuthSystem.API.Models.DTOs;

/// <summary>Un cambio solicitado por HR para el rol de jefe inmediato.</summary>
public sealed class LeadershipRoleSyncItem
{
    /// <summary>Id del empleado en HR (tbl_UserEmployees.HrEmployeeId).</summary>
    public int EmployeeId { get; set; }

    /// <summary>true = otorgar el rol; false = revocar (solo asignaciones hechas por la sincronización).</summary>
    public bool Grant { get; set; }

    /// <summary>
    /// Vencimiento tal como llega en el JSON (texto crudo) para poder rechazar valores con zona horaria.
    /// Formato aceptado: yyyy-MM-ddTHH:mm:ss en hora de Ecuador, sin Z ni desplazamiento.
    /// </summary>
    [JsonPropertyName("expiresAt")]
    public string? ExpiresAtText { get; set; }

    /// <summary>Vencimiento ya validado (hora de Ecuador) o null; lo asigna el controlador.</summary>
    [JsonIgnore]
    public DateTime? ExpiresAt { get; set; }

    /// <summary>Motivo; se guarda truncado a 300 caracteres.</summary>
    public string? Reason { get; set; }
}

/// <summary>Cuerpo de la solicitud de sincronización.</summary>
public sealed class LeadershipRoleSyncRequest
{
    /// <summary>Cambios a aplicar (máximo 2000).</summary>
    public List<LeadershipRoleSyncItem>? Items { get; set; }
}

/// <summary>Elemento omitido con su motivo.</summary>
public sealed record LeadershipRoleSyncSkipped(int EmployeeId, string Reason);

/// <summary>Resultado de la sincronización.</summary>
public sealed record LeadershipRoleSyncResult(int Granted, int Revoked, List<LeadershipRoleSyncSkipped> Skipped);
