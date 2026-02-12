using FreshFarmMarket.Models;
using FreshFarmMarket.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using System.ComponentModel.DataAnnotations;

namespace FreshFarmMarket.Pages.Account
{
    [AllowAnonymous]
    public class Verify2faModel : PageModel
    {
        private readonly SignInManager<ApplicationUser> _signInManager;
        private readonly UserManager<ApplicationUser> _userManager;
        private readonly IAuditService _auditService;
        private readonly ISessionService _sessionService;

        public Verify2faModel(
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

        [BindProperty]
        public InputModel Input { get; set; } = new();

        public string? ReturnUrl { get; set; }
        public bool RememberMe { get; set; }

        public class InputModel
        {
            [Required(ErrorMessage = "Verification code is required")]
            [StringLength(7, MinimumLength = 6, ErrorMessage = "The code must be 6 digits")]
            [Display(Name = "Authenticator Code")]
            public string TwoFactorCode { get; set; } = string.Empty;

            [Display(Name = "Remember this device")]
            public bool RememberMachine { get; set; }
        }

        public async Task<IActionResult> OnGetAsync(string? returnUrl = null, bool rememberMe = false)
        {
            // Ensure user has gone through login page first
            var user = await _signInManager.GetTwoFactorAuthenticationUserAsync();
            if (user == null)
            {
                return RedirectToPage("/Account/Login");
            }

            ReturnUrl = returnUrl ?? Url.Content("~/");
            RememberMe = rememberMe;

            return Page();
        }

        public async Task<IActionResult> OnPostAsync(string? returnUrl = null, bool rememberMe = false)
        {
            returnUrl ??= Url.Content("~/");

            if (!ModelState.IsValid)
            {
                return Page();
            }

            var user = await _signInManager.GetTwoFactorAuthenticationUserAsync();
            if (user == null)
            {
                return RedirectToPage("/Account/Login");
            }

            var authenticatorCode = Input.TwoFactorCode.Replace(" ", string.Empty).Replace("-", string.Empty);

            var result = await _signInManager.TwoFactorAuthenticatorSignInAsync(
                authenticatorCode, rememberMe, Input.RememberMachine);

            if (result.Succeeded)
            {
                // Create secure session
                var sessionId = await _sessionService.CreateSessionAsync(user.Id);
                HttpContext.Session.SetString("SessionId", sessionId);
                HttpContext.Session.SetString("UserId", user.Id);

                // Update user's session info
                user.CurrentSessionId = sessionId;
                user.LastLoginAt = DateTime.UtcNow;
                await _userManager.UpdateAsync(user);

                // Log successful 2FA login
                await _auditService.LogAsync(user.Id, "Login2FA", 
                    "User logged in with 2FA successfully", true);

                return LocalRedirect(returnUrl);
            }

            if (result.IsLockedOut)
            {
                await _auditService.LogAsync(user.Id, "AccountLocked", 
                    "Account locked due to multiple failed 2FA attempts", false);
                
                ModelState.AddModelError(string.Empty, 
                    "Account locked due to multiple failed attempts. Please try again later.");
                return Page();
            }

            // Log failed 2FA attempt
            await _auditService.LogAsync(user.Id, "Login2FAFailed", 
                "Invalid 2FA code entered", false);

            ModelState.AddModelError("Input.TwoFactorCode", "Invalid authenticator code.");
            return Page();
        }

        public async Task<IActionResult> OnPostRecoveryCodeAsync(string? returnUrl = null, bool rememberMe = false)
        {
            returnUrl ??= Url.Content("~/");

            var user = await _signInManager.GetTwoFactorAuthenticationUserAsync();
            if (user == null)
            {
                return RedirectToPage("/Account/Login");
            }

            var recoveryCode = Input.TwoFactorCode.Replace(" ", string.Empty);

            var result = await _signInManager.TwoFactorRecoveryCodeSignInAsync(recoveryCode);

            if (result.Succeeded)
            {
                // Create secure session
                var sessionId = await _sessionService.CreateSessionAsync(user.Id);
                HttpContext.Session.SetString("SessionId", sessionId);
                HttpContext.Session.SetString("UserId", user.Id);

                user.CurrentSessionId = sessionId;
                user.LastLoginAt = DateTime.UtcNow;
                await _userManager.UpdateAsync(user);

                await _auditService.LogAsync(user.Id, "LoginRecoveryCode", 
                    "User logged in using recovery code", true);

                return LocalRedirect(returnUrl);
            }

            if (result.IsLockedOut)
            {
                ModelState.AddModelError(string.Empty, "Account locked. Please try again later.");
                return Page();
            }

            ModelState.AddModelError("Input.TwoFactorCode", "Invalid recovery code.");
            return Page();
        }
    }
}
