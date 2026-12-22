using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using WsSeguUta.AuthSystem.API.Data;
using WsSeguUta.AuthSystem.API.Services.Interfaces;

namespace WsSeguUta.AuthSystem.API.Services.Implementations;

/// <inheritdoc cref="ISessionLifetimePolicy"/>
public class SessionLifetimePolicy : ISessionLifetimePolicy
{
    private const string IdleParam = "Session:IdleTimeoutMinutes";
    private const string MaxParam = "Session:MaxLifetimeMinutes";
    // 15 de inactividad del portal + 10 de vida del token + 2 de margen: se mide desde la última renovación.
    private const int DefaultIdleMinutes = 27;
    private const int DefaultMaxMinutes = 12 * 60;
    private static readonly TimeSpan ParamCacheTtl = TimeSpan.FromMinutes(5);

    private readonly AuthDbContext _db;
    private readonly IMemoryCache _cache;
    private readonly ILogger<SessionLifetimePolicy> _logger;

    public SessionLifetimePolicy(AuthDbContext db, IMemoryCache cache, ILogger<SessionLifetimePolicy> logger)
    {
        _db = db; _cache = cache; _logger = logger;
    }

    /// <inheritdoc/>
    public async Task<TimeSpan> GetIdleTimeoutAsync() =>
        TimeSpan.FromMinutes(await GetMinutesAsync(IdleParam, DefaultIdleMinutes));

    /// <inheritdoc/>
    public async Task<DateTime> GetSessionExpiryAsync(DateTime start) =>
        start.AddMinutes(await GetMinutesAsync(MaxParam, DefaultMaxMinutes));

    /// <summary>Entero positivo del parámetro con caché; ante fila ausente, valor inválido o fallo de BD usa el valor por defecto.</summary>
    private async Task<int> GetMinutesAsync(string key, int fallback)
    {
        var cacheKey = "session-policy:" + key;
        if (_cache.TryGetValue(cacheKey, out int cached)) return cached;

        var value = fallback;
        try
        {
            var raw = await _db.AppParams.AsNoTracking()
                .Where(p => p.Nemonic == key).Select(p => p.Value).FirstOrDefaultAsync();
            if (int.TryParse(raw, out var minutes) && minutes > 0) value = minutes;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "No se pudo leer {Param} de auth.tbl_AppParams, usando {Fallback} min", key, fallback);
        }

        _cache.Set(cacheKey, value, ParamCacheTtl);
        return value;
    }
}
