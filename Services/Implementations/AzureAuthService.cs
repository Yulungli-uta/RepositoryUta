using Microsoft.Extensions.Caching.Memory;
using Microsoft.Identity.Client;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using WsSeguUta.AuthSystem.API.Data.Repositories;
using WsSeguUta.AuthSystem.API.Infrastructure.Identity.Contracts;
using WsSeguUta.AuthSystem.API.Models.DTOs;
using WsSeguUta.AuthSystem.API.Services.Interfaces;

namespace WsSeguUta.AuthSystem.API.Services.Implementations
{
    public class AzureAuthService : IAzureAuthService
    {
        private readonly IConfidentialClientApplication _msal;
        private readonly IConfiguration _cfg;
        private readonly IHttpClientFactory _http;
        private readonly IUserRepository _users;
        private readonly ITokenService _tokens;
        private readonly IAuthRepository _auth;
        private readonly IMemoryCache _cache;
        private readonly INotificationService _notificationService;
        private readonly IClientApplicationService _clientApplicationService;
        private readonly IIdentityProviderResolver _identityResolver;
        private readonly ILogger<AzureAuthService> _logger;

        private readonly IAppClock _clock;
        private readonly ISingleSessionPolicy _singleSession;
        private readonly ISessionLifetimePolicy _sessionLifetime;
        private readonly IServiceScopeFactory _scopeFactory;

        public AzureAuthService(
            IConfidentialClientApplication msal,
            IConfiguration cfg,
            IHttpClientFactory http,
            IUserRepository users,
            ITokenService tokens,
            IAuthRepository auth,
            IMemoryCache cache,
            INotificationService notificationService,
            IClientApplicationService clientApplicationService,
            IIdentityProviderResolver identityResolver,
            ILogger<AzureAuthService> logger,
            IAppClock clock,
            ISingleSessionPolicy singleSession,
            IServiceScopeFactory scopeFactory,
            ISessionLifetimePolicy sessionLifetime)
        {
            _singleSession = singleSession;
            _sessionLifetime = sessionLifetime;
            _scopeFactory = scopeFactory;
            _clock = clock;
            _msal = msal;
            _cfg = cfg;
            _http = http;
            _users = users;
            _tokens = tokens;
            _auth = auth;
            _cache = cache;
            _notificationService = notificationService;
            _clientApplicationService = clientApplicationService;
            _identityResolver = identityResolver;
            _logger = logger;
        }

        private async Task ValidateClientApplicationAsync(string? clientId)
        {
            var isAllowed = await _clientApplicationService.IsClientApplicationAllowedAsync(clientId);
            if (!isAllowed)
            {
                _logger.LogWarning(
                    "[AZURE-LOGIN] Rechazado: aplicación cliente no autorizada. ClientId={ClientId}",
                    clientId);
                throw new UnauthorizedAccessException("Aplicación cliente no autorizada.");
            }
        }

        public async Task<(string Url, string State)> BuildAuthUrlAsync(string? clientId = null, string? browserId = null, string? codeChallenge = null, string? deviceInfo = null)
        {
            await ValidateClientApplicationAsync(clientId);

            var normalizedClientId = clientId!.Trim();
            var stateGuid = Guid.NewGuid().ToString("N");

            var stateData = new
            {
                stateId = stateGuid,
                clientId = normalizedClientId,
                browserId,
                deviceInfo,
                // Viaja codificado dentro del propio "state" de OAuth: Microsoft lo devuelve
                // intacto en el callback, así que no hace falta guardarlo aparte en caché.
                codeChallenge,
                timestamp = _clock.Now.ToString("O"),
                source = "azure_auth"
            };

            var stateJson = System.Text.Json.JsonSerializer.Serialize(stateData);
            var stateEncoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(stateJson));

            _cache.Set($"ms_state:{stateGuid}", stateData, TimeSpan.FromMinutes(10));

            var redirect = _cfg["AzureAd:RedirectUri"]!;
            var scopes = new[] { "openid", "profile", "email", "offline_access", "User.Read" };

            var url = await _msal.GetAuthorizationRequestUrl(scopes)
                .WithRedirectUri(redirect)
                .WithExtraQueryParameters(new Dictionary<string, string> { { "state", stateEncoded } })
                .ExecuteAsync();

            return (url.ToString(), stateEncoded);
        }

        public async Task<TokenPair?> HandleCallbackAsync(string code, string state, string? ipAddress = null, string? userAgent = null, string? deviceInfo = null, string? reference = null)
        {
            var stateJson = Encoding.UTF8.GetString(Convert.FromBase64String(state));
            var stateData = System.Text.Json.JsonDocument.Parse(stateJson).RootElement;

            var stateId = stateData.GetProperty("stateId").GetString();
            var cacheKey = $"ms_state:{stateId}";

            _logger.LogInformation("[AZURE-LOGIN] Callback recibido. StateId={StateId}", stateId);
            if (!_cache.TryGetValue(cacheKey, out _))
            {
                _logger.LogWarning(
                    "[AZURE-LOGIN] Rechazado: state inválido o expirado (o ya usado). StateId={StateId}",
                    stateId);
                await RecordLoginFailureAsync("AZURE_STATE_INVALID", null, reference, ipAddress, userAgent, deviceInfo);
                throw new AzureLoginRejectedException(AzureLoginFailureCodes.ExpiredAttempt, "State inválido o expirado.");
            }

            // Eliminar el state inmediatamente para evitar reutilización (anti-replay)
            _cache.Remove(cacheKey);

            var clientId = stateData.TryGetProperty("clientId", out var cProp) && cProp.ValueKind != System.Text.Json.JsonValueKind.Null
                ? cProp.GetString()
                : null;
            var browserId = stateData.TryGetProperty("browserId", out var bProp) && bProp.ValueKind != System.Text.Json.JsonValueKind.Null
                ? bProp.GetString()
                : null;
            // El callback de Azure es una navegación del navegador (redirect de Microsoft), no
            // un fetch con headers propios — X-Device-Info nunca llega aquí. Por eso viaja
            // dentro del "state" (igual que browserId) desde BuildAuthUrlAsync.
            var stateDeviceInfo = stateData.TryGetProperty("deviceInfo", out var dProp) && dProp.ValueKind != System.Text.Json.JsonValueKind.Null
                ? dProp.GetString()
                : null;
            deviceInfo = stateDeviceInfo ?? deviceInfo;

            await ValidateClientApplicationAsync(clientId);

            var redirect = _cfg["AzureAd:RedirectUri"]!;
            var scopes = new[] { "openid", "profile", "email", "offline_access", "User.Read" };
            var result = await _msal.AcquireTokenByAuthorizationCode(scopes, code)
                .ExecuteAsync();

            var client = _http.CreateClient();
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", result.AccessToken);
            var res = await client.GetAsync("https://graph.microsoft.com/v1.0/me");
            res.EnsureSuccessStatusCode();
            var json = await res.Content.ReadAsStringAsync();
            var doc = System.Text.Json.JsonDocument.Parse(json).RootElement;
            var email = doc.GetProperty("userPrincipalName").GetString() ?? "";
            var azureIdStr = doc.TryGetProperty("id", out var idProp) ? idProp.GetString() : null;

            // Validación de dominio institucional (opcional — no rompe si AzureAd:AllowedDomain no está configurado)
            var allowedDomain = _cfg["AzureAd:AllowedDomain"];
            if (!string.IsNullOrWhiteSpace(allowedDomain) &&
                !email.EndsWith($"@{allowedDomain}", StringComparison.OrdinalIgnoreCase))
            {
                _logger.LogWarning(
                    "[AZURE-LOGIN] Rechazado: dominio no institucional. Email={Email}, DominioEsperado={AllowedDomain}",
                    email, allowedDomain);
                await RecordLoginFailureAsync("AZURE_DOMAIN_REJECTED", email, reference, ipAddress, userAgent, deviceInfo);
                throw new AzureLoginRejectedException(AzureLoginFailureCodes.NoAccess, "Solo se permiten cuentas institucionales.");
            }

            var user = await _users.FindByEmailAsync(email);
            if (user is null)
            {
                _logger.LogWarning(
                    "[AZURE-LOGIN] Rechazado: MFA de Azure exitoso pero no existe usuario local para este correo. Email={Email}, AzureObjectId={AzureId}",
                    email, azureIdStr);
                await RecordLoginFailureAsync("AZURE_NO_LOCAL_USER", email, reference, ipAddress, userAgent, deviceInfo);
                return null;
            }
            if (!user.IsActive)
            {
                _logger.LogWarning("[AZURE-LOGIN] Rechazado: usuario local inactivo. ref={Reference}", reference);
                await RecordLoginFailureAsync("AZURE_USER_INACTIVE", email, reference, ipAddress, userAgent, deviceInfo);
                throw new AzureLoginRejectedException(AzureLoginFailureCodes.NoAccess, "Acceso no permitido.");
            }
            _logger.LogInformation("[AZURE-LOGIN] Usuario autenticado: {UserId}, {Email}", user.Id, email);

            // Sincronizar AzureObjectId en cada login para que el cambio de contraseña funcione
            if (azureIdStr != null && Guid.TryParse(azureIdStr, out var parsedObjectId))
                await _users.SyncAzureObjectIdAsync(user.Id, parsedObjectId);
            var roles = await _users.GetRolesAsync(user.Id);
            _logger.LogInformation("***************usuario tiene roles: {roles}", roles);
            var adGroups = await GetAdGroupsAsync(email);
            _logger.LogInformation("***************usuario tiene roles: {adGroups}", adGroups);
            var hrEmployeeId = await _users.GetHrEmployeeIdAsync(user.Id);
            var newSessionId = Guid.NewGuid();
            var access = await _tokens.CreateAsync(user.Id, email, roles, adGroups, hrEmployeeId, sessionId: newSessionId);
            var refresh = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48));
            var refreshHash = _tokens.Hash(refresh);
            var session = await _auth.CreateSessionAsync(user.Id, access, refreshHash, await _sessionLifetime.GetSessionExpiryAsync(_clock.Now), deviceInfo, ipAddress, userAgent, browserId, sessionId: newSessionId);

            // Cierra las sesiones anteriores del mismo navegador (interruptor: Security:SupersedeBrowserSessions)
            if (_cfg.GetValue("Security:SupersedeBrowserSessions", true))
            {
                try
                {
                    await _auth.RevokeOtherBrowserSessionsAsync(user.Id, browserId, session.SessionId);
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "No se pudieron cerrar las sesiones previas del navegador. UserId: {UserId}", user.Id);
                }
            }

            await _users.SetLastLoginAsync(user.Id, _clock.Now);
            await _auth.InsertLoginAsync(user.Id, email, true, "AzureAD", "Success", null, session.SessionId, ipAddress, userAgent, deviceInfo);

            return new TokenPair(access, refresh);
        }

        // Entrada de caché para la entrega PKCE de un solo uso. TokenPair real solo vive
        // aquí (en memoria del servidor) hasta que se canjea o expira; nunca sale por WebSocket.
        private sealed class DeliveryCodeEntry
        {
            public required TokenPair Pair { get; init; }
            public required string CodeChallenge { get; init; }
            public string? BrowserId { get; init; }

            // Dueño único de la entrega (Interlocked): 0 = pendiente, 1 = canjeada o cancelada, 2 = vencida.
            // Evita que un canje y el vencimiento simultáneos entreguen tokens de una sesión ya descartada.
            public int State;

            public bool TryClaim(int newState) => Interlocked.CompareExchange(ref State, newState, 0) == 0;
        }

        private const int DeliveryClaimed = 1;
        private const int DeliveryExpired = 2;

        // Índice del reclamo: (browserId, codeChallenge) -> deliveryCode, con la misma vida útil que la entrega.
        // Se guarda con una clave hash para no dejar browserId ni challenge en claro en la caché.
        private bool PendingClaimEnabled => _cfg.GetValue("AzureAd:PendingClaimEnabled", true);

        private static string PendingKey(string browserId, string codeChallenge) =>
            "pending:" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{browserId}|{codeChallenge}")));

        // 300s (antes 120s): 120 era muy ajustado para MFA lento (SMS demorado, aprobación
        // push tardía) — el usuario completaba el login en Azure pero el deliveryCode ya
        // había expirado al momento de canjearlo, sin ningún aviso claro del motivo.
        private static readonly TimeSpan DeliveryCodeLifetime = TimeSpan.FromSeconds(300);

        public async Task<(TokenPair? Pair, string? DeliveryCode)> CompleteLoginAndIssueDeliveryCodeAsync(
            string code, string state, string? ipAddress = null, string? userAgent = null, string? deviceInfo = null, string? reference = null)
        {
            // El codeChallenge se lee del propio parámetro "state" (Microsoft lo devuelve
            // intacto), ANTES de que HandleCallbackAsync consuma la entrada anti-replay de
            // ms_state — son cachés distintas, no hay conflicto entre ambas lecturas.
            string? codeChallenge = null;
            string? stateBrowserId = null;
            try
            {
                var stateJson = Encoding.UTF8.GetString(Convert.FromBase64String(state));
                var stateData = System.Text.Json.JsonDocument.Parse(stateJson).RootElement;
                if (stateData.TryGetProperty("codeChallenge", out var ccProp) &&
                    ccProp.ValueKind == System.Text.Json.JsonValueKind.String)
                {
                    codeChallenge = ccProp.GetString();
                }
                if (stateData.TryGetProperty("browserId", out var bidProp) &&
                    bidProp.ValueKind == System.Text.Json.JsonValueKind.String)
                {
                    stateBrowserId = bidProp.GetString();
                }
            }
            catch
            {
                // State no parseable: HandleCallbackAsync lanzará su propia validación abajo.
            }

            // Reutiliza el método existente TAL CUAL — no se modifica su lógica de validación,
            // intercambio con Microsoft ni emisión de tokens.
            var pair = await HandleCallbackAsync(code, state, ipAddress, userAgent, deviceInfo, reference);
            if (pair is null) return (null, null);

            if (string.IsNullOrWhiteSpace(codeChallenge))
            {
                // Cliente que no envió codeChallenge (frontend no actualizado aún): se retorna
                // el pair para que el llamador decida el fallback de compatibilidad.
                return (pair, null);
            }

            var deliveryCode = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
            var deliveryEntry = new DeliveryCodeEntry { Pair = pair, CodeChallenge = codeChallenge, BrowserId = stateBrowserId };
            var deliveryOptions = new MemoryCacheEntryOptions { AbsoluteExpirationRelativeToNow = DeliveryCodeLifetime };
            if (TryReadSessionId(pair) is Guid issuedSessionId)
                deliveryOptions.RegisterPostEvictionCallback(
                    OnDeliveryEvicted, new ExpiredDeliveryState(deliveryEntry, issuedSessionId, _scopeFactory, _logger));
            _cache.Set($"delivery:{deliveryCode}", deliveryEntry, deliveryOptions);

            if (PendingClaimEnabled && !string.IsNullOrWhiteSpace(stateBrowserId))
                _cache.Set(PendingKey(stateBrowserId, codeChallenge), deliveryCode, DeliveryCodeLifetime);

            return (pair, deliveryCode);
        }

        public string? ClaimPendingDelivery(string browserId, string codeChallenge)
        {
            if (!PendingClaimEnabled || string.IsNullOrWhiteSpace(browserId) || string.IsNullOrWhiteSpace(codeChallenge))
                return null;

            if (_cache.TryGetValue(PendingKey(browserId, codeChallenge), out string? deliveryCode)
                && !string.IsNullOrEmpty(deliveryCode)
                && _cache.TryGetValue($"delivery:{deliveryCode}", out DeliveryCodeEntry? entry) && entry is not null)
            {
                _logger.LogInformation("[AZURE-LOGIN] Login pendiente reclamado por la pestaña (el aviso de entrega no había llegado).");
                return deliveryCode;
            }
            return null;
        }

        public async Task RecordLoginFailureAsync(string reason, string? email, string? reference, string? ipAddress, string? userAgent, string? deviceInfo)
        {
            try
            {
                var detail = $"{reason} ref={reference ?? "-"}" + (string.IsNullOrWhiteSpace(email) ? "" : $" email={email}");
                if (detail.Length > 300) detail = detail[..300];
                await _auth.InsertLoginAsync(null, email ?? "", false, "AzureAD", "Failed", detail, null, ipAddress, userAgent, deviceInfo);
            }
            catch (Exception ex)
            {
                // Es constancia de auditoría: si falla no debe tapar el error original del login.
                _logger.LogError(ex, "[AZURE-LOGIN] No se pudo registrar el intento fallido en el historial de acceso.");
            }
        }

        public async Task<TokenPair?> ExchangeDeliveryCodeAsync(string deliveryCode, string codeVerifier, bool confirmTakeover = false, bool cancel = false)
        {
            var cacheKey = $"delivery:{deliveryCode}";
            if (!_cache.TryGetValue(cacheKey, out DeliveryCodeEntry? entry) || entry is null)
            {
                // Causa más común: el usuario tardó más de DeliveryCodeLifetime (120s) en
                // completar el MFA, o el mensaje de WebSocket llegó tarde/se perdió y el
                // cliente reintentó el canje después de que expiró.
                _logger.LogWarning(
                    "[AZURE-LOGIN] Canje de deliveryCode falló: no existe o ya expiró (vida útil {Lifetime}s).",
                    DeliveryCodeLifetime.TotalSeconds);
                return null;
            }

            var computedChallenge = ComputeCodeChallengeBase64Url(codeVerifier);

            // Comparación en tiempo constante: evita filtrar por timing si el challenge
            // coincide parcialmente.
            var matches = CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(computedChallenge),
                Encoding.UTF8.GetBytes(entry.CodeChallenge));

            if (!matches)
            {
                // Causa más común: azureCodeVerifierRef se perdió en el cliente (recarga de
                // pestaña durante el login) y se está canjeando con un verifier distinto al
                // que generó el codeChallenge original.
                _logger.LogWarning(
                    "[AZURE-LOGIN] Canje de deliveryCode falló: codeVerifier no coincide con el codeChallenge original.");
                return null;
            }

            // La sesión puede haberse revocado (o el usuario desactivarse) entre la emisión y el canje:
            // se responde igual que un código inválido, sin revelar el motivo.
            if (!await IsIssuedSessionUsableAsync(entry.Pair))
            {
                _logger.LogWarning("[AZURE-LOGIN] Canje de deliveryCode rechazado: sesión revocada o usuario inactivo.");
                // Sus tokens no se entregan: si la sesión siguiera activa quedaría huérfana (el Remove anula el descarte por vencimiento).
                if (entry.TryClaim(DeliveryClaimed) && TryReadSessionId(entry.Pair) is Guid rejectedSid)
                    await _singleSession.DiscardAsync(rejectedSid, revokedBy: "DeliveryRejected");
                RemoveDelivery(cacheKey, entry);
                return null;
            }

            // Sesión única (SINGLE_SESSION_MODE): se decide AQUÍ porque es la pestaña, con su codeVerifier, quien puede
            // responder la confirmación. Si hay otra sesión viva y no confirmó, el código NO se consume (puede reintentar).
            var single = await _singleSession.EvaluateIssuedAsync(entry.Pair, entry.BrowserId);
            if (cancel)
            {
                // El sid se lee del propio token si la evaluación no lo resolvió (fallo transitorio de BD).
                if (entry.TryClaim(DeliveryClaimed) && (single.SessionId ?? TryReadSessionId(entry.Pair)) is Guid cancelSid)
                    await _singleSession.DiscardAsync(cancelSid);
                RemoveDelivery(cacheKey, entry);
                return null;
            }
            if (single.Applies && single.Other is not null && !confirmTakeover)
                throw new SessionConflictException(single.Other);

            // A partir de aquí la entrega se consume: si venció mientras se evaluaba, su sesión ya se descartó y no se entrega nada.
            if (!entry.TryClaim(DeliveryClaimed))
            {
                _logger.LogWarning("[AZURE-LOGIN] Canje de deliveryCode rechazado: la entrega venció durante el canje.");
                RemoveDelivery(cacheKey, entry);
                return null;
            }
            if (single.Applies && single.UserId.HasValue && single.SessionId.HasValue)
                await _singleSession.EnforceAsync(single.UserId.Value, entry.BrowserId, single.SessionId.Value);

            // Un solo uso: se retira de la caché apenas se valida correctamente.
            RemoveDelivery(cacheKey, entry);
            return entry.Pair;
        }

        /// <summary>
        /// Verifica que la sesión del par emitido siga activa y que su usuario siga activo.
        /// Un token sin claim "sid" (formato legado) no se puede comprobar y se deja pasar.
        /// </summary>
        private async Task<bool> IsIssuedSessionUsableAsync(TokenPair pair)
        {
            Guid sid;
            try
            {
                var jwt = new System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler().ReadJwtToken(pair.AccessToken);
                if (!Guid.TryParse(jwt.Claims.FirstOrDefault(c => c.Type == "sid")?.Value, out sid))
                    return true;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "[AZURE-LOGIN] No se pudo leer el sid del token emitido; se permite el canje.");
                return true;
            }
            return await _auth.IsSessionAndUserActiveAsync(sid);
        }

        /// <summary>Lee el claim "sid" del token emitido; null si no lo trae o no se puede leer.</summary>
        private static Guid? TryReadSessionId(TokenPair pair)
        {
            try
            {
                var jwt = new System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler().ReadJwtToken(pair.AccessToken);
                return Guid.TryParse(jwt.Claims.FirstOrDefault(c => c.Type == "sid")?.Value, out var sid) ? sid : null;
            }
            catch
            {
                return null;
            }
        }

        /// <summary>
        /// Una entrega que vence sin canjearse (aviso de sesión única sin respuesta, pestaña cerrada o MFA abandonado)
        /// deja una sesión "Activa" cuyos tokens nunca llegaron al navegador: se descarta para que no figure como
        /// sesión paralela ni dispare un aviso falso de "sesión en otro dispositivo" en el siguiente inicio.
        /// El canje y la cancelación retiran la entrada (motivo Removed), así que solo actúa ante el vencimiento.
        /// Corre fuera de la petición original: usa su propio ámbito de servicios.
        /// </summary>
        private static void OnDeliveryEvicted(object key, object? value, EvictionReason reason, object? state)
        {
            if (reason != EvictionReason.Expired || state is not ExpiredDeliveryState s) return;
            // Si el canje o la cancelación ya tomaron la entrega, no se toca la sesión.
            if (!s.Entry.TryClaim(DeliveryExpired)) return;
            _ = DiscardExpiredAsync(s);
        }

        private static async Task DiscardExpiredAsync(ExpiredDeliveryState s)
        {
            try
            {
                await using var scope = s.ScopeFactory.CreateAsyncScope();
                var policy = scope.ServiceProvider.GetRequiredService<ISingleSessionPolicy>();
                if (await policy.DiscardAsync(s.SessionId, CancellationToken.None, "DeliveryExpired"))
                    s.Logger.LogInformation("[AZURE-LOGIN] Entrega vencida sin canjear: sesión {SessionId} descartada.", s.SessionId);
            }
            catch (Exception ex)
            {
                s.Logger.LogError(ex, "[AZURE-LOGIN] No se pudo descartar la sesión {SessionId} de una entrega vencida.", s.SessionId);
            }
        }

        // Estado explícito del callback de vencimiento: no captura la instancia scoped del servicio.
        private sealed record ExpiredDeliveryState(DeliveryCodeEntry Entry, Guid SessionId, IServiceScopeFactory ScopeFactory, ILogger Logger);

        private void RemoveDelivery(string cacheKey, DeliveryCodeEntry entry)
        {
            _cache.Remove(cacheKey);
            if (!string.IsNullOrWhiteSpace(entry.BrowserId))
                _cache.Remove(PendingKey(entry.BrowserId, entry.CodeChallenge));
        }

        /// <summary>
        /// codeChallenge = base64url(SHA-256(codeVerifier)), según RFC 7636.
        /// El frontend debe calcularlo con la misma codificación (ver pkce.ts).
        /// </summary>
        private static string ComputeCodeChallengeBase64Url(string codeVerifier)
        {
            var hash = SHA256.HashData(Encoding.UTF8.GetBytes(codeVerifier));
            return Convert.ToBase64String(hash)
                .Replace('+', '-')
                .Replace('/', '_')
                .TrimEnd('=');
        }

        private async Task<string[]> GetAdGroupsAsync(string email)
        {
            try
            {
                var dir = _identityResolver.GetDirectory("LocalAd");
                var adUser = await dir.GetUserByEmailAsync(email);
                if (adUser is null)
                {
                    _logger.LogInformation("[AD-GROUPS] Usuario {Email} no encontrado en AD local, se omiten grupos", email);
                    return [];
                }
                var groups = await dir.GetUserGroupsAsync(adUser.Id);
                var names = groups.Select(g => g.Name).ToArray();
                _logger.LogInformation("[AD-GROUPS] {Count} grupos obtenidos del AD para {Email}: {Groups}",
                    names.Length, email, string.Join(", ", names));
                return names;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[AD-GROUPS] Error al consultar AD para {Email}, se continúa sin grupos", email);
                return [];
            }
        }
    }
}
