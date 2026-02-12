using FreshFarmMarket.Models;
using FreshFarmMarket.Services;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace FreshFarmMarket.Pages.Account
{
    public class LogoutModel : PageModel
    {
        private readonly SignInManager<ApplicationUser> _signInManager;
        private readonly UserManager<ApplicationUser> _userManager;
        private readonly IAuditService _auditService;
        private readonly ISessionService _sessionService;

        public LogoutModel(
            SignInManager<ApplicationUser> signInManager,
            UserManager<ApplicationUser> userManager,
            IAuditService auditService,
            ISessionService sessionService)
        {
            _signInManager = signInManager;
            _userManager = userManager;
            _auditService = auditService;
            _sessionService = sessionService;
        }

        public async Task<IActionResult> OnGetAsync()
        {
            return await PerformLogout();
        }

        public async Task<IActionResult> OnPostAsync()
        {
            return await PerformLogout();
        }

        private async Task<IActionResult> PerformLogout()
        {
            var userId = HttpContext.Session.GetString("UserId");
            var sessionId = HttpContext.Session.GetString("SessionId");

            if (!string.IsNullOrEmpty(userId))
            {
                // Log the logout action
                await _auditService.LogAsync(userId, "Logout", "User logged out", true);

                // Invalidate the session in database
                if (!string.IsNullOrEmpty(sessionId))
                {
                    await _sessionService.InvalidateSessionAsync(userId, sessionId);
                }

                // Update user's current session
                var user = await _userManager.FindByIdAsync(userId);
                if (user != null)
                {
                    user.CurrentSessionId = null;
                    await _userManager.UpdateAsync(user);
                }
            }

            // Clear session
            HttpContext.Session.Clear();

            // Sign out
            await _signInManager.SignOutAsync();

            // Remove authentication cookie
            foreach (var cookie in Request.Cookies.Keys)
            {
                Response.Cookies.Delete(cookie);
            }

            return RedirectToPage("/Account/Login");
        }
    }
}
