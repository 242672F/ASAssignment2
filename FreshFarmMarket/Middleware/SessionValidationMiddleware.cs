using FreshFarmMarket.Data;
using FreshFarmMarket.Services;
using Microsoft.EntityFrameworkCore;

namespace FreshFarmMarket.Middleware
{
    public class SessionValidationMiddleware
    {
        private readonly RequestDelegate _next;

        public SessionValidationMiddleware(RequestDelegate next)
        {
            _next = next;
        }

        public async Task InvokeAsync(HttpContext context, ISessionService sessionService, AuthDbContext dbContext)
        {
            // Skip for non-authenticated requests or specific paths
            if (!context.User.Identity?.IsAuthenticated ?? true)
            {
                await _next(context);
                return;
            }

            var path = context.Request.Path.Value?.ToLower() ?? "";
            if (path.Contains("/account/login") || 
                path.Contains("/account/logout") || 
                path.Contains("/account/register") ||
                path.Contains("/error"))
            {
                await _next(context);
                return;
            }

            var userId = context.Session.GetString("UserId");
            var sessionId = context.Session.GetString("SessionId");

            if (string.IsNullOrEmpty(userId) || string.IsNullOrEmpty(sessionId))
            {
                // No session info, redirect to login
                context.Response.Redirect("/Account/Login?expired=true");
                return;
            }

            // Validate session
            var isValidSession = await sessionService.ValidateSessionAsync(userId, sessionId);
            if (!isValidSession)
            {
                // Session expired or invalidated
                context.Session.Clear();
                context.Response.Redirect("/Account/Login?expired=true");
                return;
            }

            // Check for multiple login (another session is active)
            var user = await dbContext.Users.FindAsync(userId);
            if (user != null && user.CurrentSessionId != null && user.CurrentSessionId != sessionId)
            {
                // Another session is active, this session is invalidated
                await sessionService.InvalidateSessionAsync(userId, sessionId);
                context.Session.Clear();
                context.Response.Redirect("/Account/Login?multipleLogin=true");
                return;
            }

            // Update session activity
            await sessionService.UpdateSessionActivityAsync(sessionId);

            await _next(context);
        }
    }

    public static class SessionValidationMiddlewareExtensions
    {
        public static IApplicationBuilder UseSessionValidation(this IApplicationBuilder builder)
        {
            return builder.UseMiddleware<SessionValidationMiddleware>();
        }
    }
}
