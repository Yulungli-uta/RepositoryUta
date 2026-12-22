using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;

namespace WsSeguUta.AuthSystem.API.Security;

/// <summary>
/// Filtro de autorización para canales servicio-a-servicio internos (sin token de usuario).
/// Valida el encabezado <c>X-Internal-Api-Key</c> contra la clave configurada en
/// <c>InternalApi:LeadershipRolesKey</c> (variable de entorno <c>InternalApi__LeadershipRolesKey</c>).
/// Falla cerrado: sin clave configurada (o con menos de 32 caracteres) responde 503; clave ausente o incorrecta responde 401
/// sin indicar el motivo. La clave nunca se registra en logs.
/// </summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
public sealed class InternalApiKeyAttribute : Attribute, IAsyncAuthorizationFilter
{
    /// <summary>Nombre del encabezado HTTP que transporta la clave.</summary>
    public const string HeaderName = "X-Internal-Api-Key";

    /// <summary>Clave de configuración donde vive el secreto.</summary>
    public const string ConfigKey = "InternalApi:LeadershipRolesKey";

    /// <summary>Longitud mínima aceptada para la clave; una más corta se trata como no configurada.</summary>
    public const int MinKeyLength = 32;

    /// <summary>Indica si la clave configurada es utilizable (no vacía y de al menos 32 caracteres).</summary>
    public static bool IsKeyUsable(string? key) => !string.IsNullOrWhiteSpace(key) && key.Length >= MinKeyLength;

    /// <inheritdoc/>
    public Task OnAuthorizationAsync(AuthorizationFilterContext context)
    {
        var http = context.HttpContext;
        var config = http.RequestServices.GetRequiredService<IConfiguration>();
        var logger = http.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("InternalApiKey");

        var expected = config[ConfigKey];
        if (!IsKeyUsable(expected))
        {
            logger.LogError("Canal interno de roles de jefatura no configurado o con clave menor a {MinLength} caracteres ({ConfigKey}).", MinKeyLength, ConfigKey);
            context.Result = new StatusCodeResult(StatusCodes.Status503ServiceUnavailable);
            return Task.CompletedTask;
        }

        var provided = http.Request.Headers[HeaderName].ToString();
        if (!FixedTimeEquals(provided, expected))
        {
            logger.LogWarning("Clave interna inválida o ausente desde {Ip}.", http.Connection.RemoteIpAddress);
            context.Result = new UnauthorizedResult();
        }

        return Task.CompletedTask;
    }

    /// <summary>Comparación en tiempo constante; hashea ambos lados para no filtrar la longitud.</summary>
    private static bool FixedTimeEquals(string provided, string expected)
    {
        if (string.IsNullOrEmpty(provided)) return false;
        var a = SHA256.HashData(Encoding.UTF8.GetBytes(provided));
        var b = SHA256.HashData(Encoding.UTF8.GetBytes(expected));
        return CryptographicOperations.FixedTimeEquals(a, b);
    }
}
