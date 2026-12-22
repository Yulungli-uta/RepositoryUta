using System.Globalization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using WsSeguUta.AuthSystem.API.Models.DTOs;
using WsSeguUta.AuthSystem.API.Security;
using WsSeguUta.AuthSystem.API.Services.Interfaces;

namespace WsSeguUta.AuthSystem.API.Controllers;

/// <summary>
/// Canal interno servicio-a-servicio para que HrBackend sincronice el rol R_JEFE_INMEDIATO.
/// Se autentica SOLO con la clave interna (no acepta JWT de usuario) y ningún otro endpoint acepta esa clave.
/// </summary>
[ApiController, Route("api/internal/leadership-roles")]
[AllowAnonymous, InternalApiKey, EnableRateLimiting("internal-sync")]
public class InternalLeadershipRolesController : ControllerBase
{
    private const int MaxItems = 2000;
    private const string ExpiresAtFormat = "yyyy-MM-dd'T'HH:mm:ss";
    private readonly ILeadershipRoleSyncService _sync;
    private readonly ILogger<InternalLeadershipRolesController> _logger;

    public InternalLeadershipRolesController(ILeadershipRoleSyncService sync, ILogger<InternalLeadershipRolesController> logger)
    {
        _sync = sync;
        _logger = logger;
    }

    /// <summary>Otorga o revoca R_JEFE_INMEDIATO para una lista de empleados, en una transacción.</summary>
    [HttpPost("sync")]
    public async Task<IActionResult> Sync([FromBody] LeadershipRoleSyncRequest request, CancellationToken ct)
    {
        if (request?.Items is null)
            return BadRequest(new { message = "items es obligatorio" });
        if (request.Items.Count > MaxItems)
            return BadRequest(new { message = $"máximo {MaxItems} items" });
        if (request.Items.Any(i => i is null || i.EmployeeId <= 0))
            return BadRequest(new { message = "employeeId inválido" });

        // expiresAt se acepta solo como hora local de Ecuador sin zona (yyyy-MM-ddTHH:mm:ss).
        foreach (var item in request.Items)
        {
            if (string.IsNullOrWhiteSpace(item.ExpiresAtText))
            {
                item.ExpiresAt = null;
                continue;
            }
            if (!DateTime.TryParseExact(item.ExpiresAtText, ExpiresAtFormat, CultureInfo.InvariantCulture,
                    DateTimeStyles.None, out var parsed))
                return BadRequest(new { message = "expiresAt inválido: use yyyy-MM-ddTHH:mm:ss sin zona horaria" });
            item.ExpiresAt = parsed;
        }

        try
        {
            var result = await _sync.SyncAsync(request.Items, ct);
            return Ok(new { granted = result.Granted, revoked = result.Revoked, skipped = result.Skipped });
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogError(ex, "Sincronización de jefaturas no disponible.");
            return StatusCode(StatusCodes.Status503ServiceUnavailable);
        }
    }
}
