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
    public class LoginModel : PageModel
    {
        private readonly SignInManager<ApplicationUser> _signInManager;
        private readonly UserManager<ApplicationUser> _userManager;
        private readonly IAuditService _auditService;
        private readonly ISessionService _sessionService;
        private readonly IReCaptchaService _reCaptchaService;
        private readonly IConfiguration _configuration;

        public LoginModel(
            SignInManager<ApplicationUser> signInManager,
            UserManager<ApplicationUser> userManager,
            IAuditService auditService,
            ISessionService sessionService,
            IReCaptchaService reCaptchaService,
            IConfiguration configuration)
        {
            _signInManager = signInManager;
            _userManager = userManager;
            _auditService = auditService;
            _sessionService = sessionService;
            _reCaptchaService = reCaptchaService;
            _configuration = configuration;
        }

        [BindProperty]
        public InputModel Input { get; set; } = new();

        public string? ReturnUrl { get; set; }
        public string? ReCaptchaSiteKey { get; set; }
        public bool RequiresTwoFactor { get; set; }

        public class InputModel
        {
            [Required(ErrorMessage = "Email is required")]
            [EmailAddress(ErrorMessage = "Invalid email address")]
            [Display(Name = "Email")]
            public string Email { get; set; } = string.Empty;

            [Required(ErrorMessage = "Password is required")]
            [DataType(DataType.Password)]
            [Display(Name = "Password")]
            public string Password { get; set; } = string.Empty;

            [Display(Name = "Remember me")]
            public bool RememberMe { get; set; }

            public string? ReCaptchaToken { get; set; }
        }

        public void OnGet(string? returnUrl = null)
        {
            ReturnUrl = returnUrl ?? Url.Content("~/");
            ReCaptchaSiteKey = _configuration["ReCaptcha:SiteKey"];
        }

        public async Task<IActionResult> OnPostAsync(string? returnUrl = null)
        {
            returnUrl ??= Url.Content("~/");
            ReCaptchaSiteKey = _configuration["ReCaptcha:SiteKey"];

            // Validate reCAPTCHA
            if (!string.IsNullOrEmpty(Input.ReCaptchaToken))
            {
                var isCaptchaValid = await _reCaptchaService.ValidateTokenAsync(Input.ReCaptchaToken);
                if (!isCaptchaValid)
                {
                    ModelState.AddModelError(string.Empty, "reCAPTCHA validation failed. Please try again.");
                    return Page();
                }
            }

            if (!ModelState.IsValid)
            {
                return Page();
            }

            // Find user
            var user = await _userManager.FindByEmailAsync(Input.Email);
            if (user == null)
            {
                await _auditService.LogAsync("unknown", "LoginAttempt", 
                    $"Failed login attempt for non-existent email: {Input.Email}", false);
                ModelState.AddModelError(string.Empty, "Invalid login attempt.");
                return Page();
            }

            // Check if account is locked
            if (await _userManager.IsLockedOutAsync(user))
            {
                var lockoutEnd = await _userManager.GetLockoutEndDateAsync(user);
                var remainingTime = lockoutEnd?.Subtract(DateTimeOffset.UtcNow);
                
                await _auditService.LogAsync(user.Id, "LoginAttempt", 
                    "Login attempt on locked account", false);
                
                ModelState.AddModelError(string.Empty, 
                    $"Account is locked. Please try again in {remainingTime?.Minutes ?? 0} minutes.");
                return Page();
            }

            // Attempt sign in
            var result = await _signInManager.PasswordSignInAsync(
                Input.Email,
                Input.Password,
                Input.RememberMe,
                lockoutOnFailure: true);

            if (result.Succeeded)
            {
                // Check for 2FA
                if (await _userManager.GetTwoFactorEnabledAsync(user))
                {
                    return RedirectToPage("/Account/Verify2fa", new { returnUrl, rememberMe = Input.RememberMe });
                }

                // Create secure session
                var sessionId = await _sessionService.CreateSessionAsync(user.Id);
                HttpContext.Session.SetString("SessionId", sessionId);
                HttpContext.Session.SetString("UserId", user.Id);

                // Update user's session info
                user.CurrentSessionId = sessionId;
                user.LastLoginAt = DateTime.UtcNow;
                await _userManager.UpdateAsync(user);

                // Log successful login
                await _auditService.LogAsync(user.Id, "Login", "User logged in successfully", true);

                return LocalRedirect(returnUrl);
            }

            if (result.RequiresTwoFactor)
            {
                return RedirectToPage("/Account/Verify2fa", new { returnUrl, rememberMe = Input.RememberMe });
            }

            if (result.IsLockedOut)
            {
                await _auditService.LogAsync(user.Id, "AccountLocked", 
                    "Account locked due to multiple failed login attempts", false);
                
                var lockoutTimeMinutes = _configuration.GetValue<int>("AccountPolicy:LockoutTimeMinutes", 15);
                ModelState.AddModelError(string.Empty, 
                    $"Account locked due to multiple failed login attempts. Try again in {lockoutTimeMinutes} minutes.");
                return Page();
            }

            // Failed login
            var failedCount = await _userManager.GetAccessFailedCountAsync(user);
            var maxAttempts = _configuration.GetValue<int>("AccountPolicy:MaxFailedAttempts", 3);
            var remainingAttempts = maxAttempts - failedCount;

            await _auditService.LogAsync(user.Id, "LoginAttempt", 
                $"Failed login attempt. Remaining attempts: {remainingAttempts}", false);

            if (remainingAttempts > 0)
            {
                ModelState.AddModelError(string.Empty, 
                    $"Invalid login attempt. {remainingAttempts} attempt(s) remaining before account lockout.");
            }
            else
            {
                ModelState.AddModelError(string.Empty, "Invalid login attempt.");
            }

            return Page();
        }
    }
}
