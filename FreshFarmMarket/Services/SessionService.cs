using FreshFarmMarket.Data;
using FreshFarmMarket.Models;
using Microsoft.EntityFrameworkCore;

namespace FreshFarmMarket.Services
{
    public interface ISessionService
    {
        Task<string> CreateSessionAsync(string userId);
        Task<bool> ValidateSessionAsync(string userId, string sessionId);
        Task InvalidateSessionAsync(string userId, string sessionId);
        Task InvalidateAllSessionsAsync(string userId);
        Task<bool> HasActiveSessionAsync(string userId, string? excludeSessionId = null);
        Task UpdateSessionActivityAsync(string sessionId);
        Task CleanupExpiredSessionsAsync();
    }

    public class SessionService : ISessionService
    {
        private readonly AuthDbContext _context;
        private readonly IHttpContextAccessor _httpContextAccessor;
        private readonly int _sessionTimeoutMinutes;
        private readonly bool _slidingExpiration;

        public SessionService(AuthDbContext context, IHttpContextAccessor httpContextAccessor, IConfiguration configuration)
        {
            _context = context;
            _httpContextAccessor = httpContextAccessor;
            _sessionTimeoutMinutes = configuration.GetValue<int>("Session:TimeoutMinutes", 30);
            _slidingExpiration = configuration.GetValue<bool>("Session:SlidingExpiration", false);
        }

        public async Task<string> CreateSessionAsync(string userId)
        {
            var httpContext = _httpContextAccessor.HttpContext;
            var sessionId = Guid.NewGuid().ToString();

            // Invalidate other sessions for this user (detect multiple logins)
            var existingSessions = await _context.UserSessions
                .Where(s => s.UserId == userId && s.IsActive)
                .ToListAsync();

            foreach (var session in existingSessions)
            {
                session.IsActive = false;
            }

            var userSession = new UserSession
            {
                UserId = userId,
                SessionId = sessionId,
                IpAddress = httpContext?.Connection?.RemoteIpAddress?.ToString(),
                UserAgent = httpContext?.Request?.Headers["User-Agent"].ToString(),
                CreatedAt = DateTime.UtcNow,
                LastActivityAt = DateTime.UtcNow,
                ExpiresAt = DateTime.UtcNow.AddMinutes(_sessionTimeoutMinutes),
                IsActive = true
            };

            _context.UserSessions.Add(userSession);
            await _context.SaveChangesAsync();

            return sessionId;
        }

        public async Task<bool> ValidateSessionAsync(string userId, string sessionId)
        {
            var session = await _context.UserSessions
                .FirstOrDefaultAsync(s => s.UserId == userId && s.SessionId == sessionId && s.IsActive);

            if (session == null)
                return false;

            if (session.ExpiresAt < DateTime.UtcNow)
            {
                session.IsActive = false;
                await _context.SaveChangesAsync();
                return false;
            }

            return true;
        }

        public async Task InvalidateSessionAsync(string userId, string sessionId)
        {
            var session = await _context.UserSessions
                .FirstOrDefaultAsync(s => s.UserId == userId && s.SessionId == sessionId);

            if (session != null)
            {
                session.IsActive = false;
                await _context.SaveChangesAsync();
            }
        }

        public async Task InvalidateAllSessionsAsync(string userId)
        {
            var sessions = await _context.UserSessions
                .Where(s => s.UserId == userId && s.IsActive)
                .ToListAsync();

            foreach (var session in sessions)
            {
                session.IsActive = false;
            }

            await _context.SaveChangesAsync();
        }

        public async Task<bool> HasActiveSessionAsync(string userId, string? excludeSessionId = null)
        {
            var query = _context.UserSessions
                .Where(s => s.UserId == userId && s.IsActive && s.ExpiresAt > DateTime.UtcNow);

            if (!string.IsNullOrEmpty(excludeSessionId))
            {
                query = query.Where(s => s.SessionId != excludeSessionId);
            }

            return await query.AnyAsync();
        }

        public async Task UpdateSessionActivityAsync(string sessionId)
        {
            var session = await _context.UserSessions
                .FirstOrDefaultAsync(s => s.SessionId == sessionId && s.IsActive);

            if (session != null)
            {
                session.LastActivityAt = DateTime.UtcNow;
                
                // Only extend session if sliding expiration is enabled
                if (_slidingExpiration)
                {
                    session.ExpiresAt = DateTime.UtcNow.AddMinutes(_sessionTimeoutMinutes);
                }
                
                await _context.SaveChangesAsync();
            }
        }

        public async Task CleanupExpiredSessionsAsync()
        {
            var expiredSessions = await _context.UserSessions
                .Where(s => s.IsActive && s.ExpiresAt < DateTime.UtcNow)
                .ToListAsync();

            foreach (var session in expiredSessions)
            {
                session.IsActive = false;
            }

            await _context.SaveChangesAsync();
        }
    }
}
