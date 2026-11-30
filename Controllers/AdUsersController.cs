using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using WsSeguUta.AuthSystem.API.Models.DTOs;
using WsSeguUta.AuthSystem.API.Services.Interfaces;

namespace WsSeguUta.AuthSystem.API.Controllers;

/// <summary>Cuenta a copiar: correo, UPN, usuario de red o cédula.</summary>
public sealed record SyncAdUserRequest(string Identifier);

/// <summary>
/// Copia en BD de los usuarios del Active Directory con su último estado. La lectura del AD y la escritura las hace
/// <see cref="IAdUsersSyncService"/>; este controlador solo expone el listado y dispara/consulta la sincronización.
/// </summary>
[ApiController, Route("api/ad-users"), Authorize(Roles = "Administrador,R_DITIC")]
public class AdUsersController : ControllerBase
{
    private readonly IAdUsersSyncService _sync;
    private readonly ILogger<AdUsersController> _logger;

    public AdUsersController(IAdUsersSyncService sync, ILogger<AdUsersController> logger)
    {
        _sync = sync;
        _logger = logger;
    }

    /// <summary>Lista paginada de la copia, con búsqueda y filtros por estado (all|enabled|disabled|locked|deleted) y tipo de cuenta.</summary>
    [HttpGet]
    public async Task<IActionResult> List(
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 20,
        [FromQuery] string? search = null,
        [FromQuery] string? status = null,
        [FromQuery] string? accountType = null,
        CancellationToken ct = default)
    {
        var result = await _sync.ListAsync(new AdUsersQuery(page, pageSize, search, status, accountType), ct);
        return Ok(ApiResponse.Ok(result));
    }

    /// <summary>Lanza la sincronización con el AD en segundo plano y responde de inmediato con la corrida creada.</summary>
    [HttpPost("sync")]
    public async Task<IActionResult> StartSync(CancellationToken ct = default)
    {
        var actor = User.FindFirstValue(ClaimTypes.Email) ?? User.FindFirstValue("email") ?? "desconocido";
        try
        {
            var run = await _sync.StartAsync(actor, ct);
            _logger.LogInformation("Sincronización del AD iniciada por {Actor} (corrida {RunId})", actor, run.Id);
            return Accepted(ApiResponse.Ok(run, "Sincronización iniciada"));
        }
        catch (AdSyncAlreadyRunningException ex)
        {
            return Conflict(ApiResponse.Fail(ex.Message));
        }
    }

    /// <summary>Copia a la BD una sola cuenta del AD (correo, UPN, usuario o cédula). Útil para probar antes de la corrida completa.</summary>
    [HttpPost("sync-user")]
    public async Task<IActionResult> SyncUser([FromBody] SyncAdUserRequest req, CancellationToken ct = default)
    {
        var actor = User.FindFirstValue(ClaimTypes.Email) ?? User.FindFirstValue("email") ?? "desconocido";
        try
        {
            var item = await _sync.SyncUserAsync(req.Identifier, actor, ct);
            return Ok(ApiResponse.Ok(item, "Cuenta copiada a la BD"));
        }
        catch (ArgumentException ex) { return BadRequest(ApiResponse.Fail(ex.Message)); }
        catch (KeyNotFoundException ex) { return NotFound(ApiResponse.Fail(ex.Message)); }
        catch (AdSyncAlreadyRunningException ex) { return Conflict(ApiResponse.Fail(ex.Message)); }
        catch (InvalidOperationException ex) { return Conflict(ApiResponse.Fail(ex.Message)); }
    }

    /// <summary>Corrida en curso (o la más reciente) y fecha de la última sincronización correcta.</summary>
    [HttpGet("sync/status")]
    public async Task<IActionResult> SyncStatus(CancellationToken ct = default)
        => Ok(ApiResponse.Ok(await _sync.GetStatusAsync(ct)));
}
