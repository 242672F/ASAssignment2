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
    public class ForgotPasswordModel : PageModel
    {
        private readonly UserManager<ApplicationUser> _userManager;
        private readonly IAuditService _auditService;
        private readonly IEmailService _emailService;
        private readonly IReCaptchaService _reCaptchaService;
        private readonly IConfiguration _configuration;
        private readonly ILogger<ForgotPasswordModel> _logger;

        public ForgotPasswordModel(
            UserManager<ApplicationUser> userManager,
            IAuditService auditService,
            IEmailService emailService,
            IReCaptchaService reCaptchaService,
            IConfiguration configuration,
            ILogger<ForgotPasswordModel> logger)
        {
            _userManager = userManager;
            _auditService = auditService;
            _emailService = emailService;
            _reCaptchaService = reCaptchaService;
            _configuration = configuration;
            _logger = logger;
        }

        [BindProperty]
        public InputModel Input { get; set; } = new();

        public bool EmailSent { get; set; }

        public string? ReCaptchaSiteKey { get; set; }

        public class InputModel
        {
            [Required(ErrorMessage = "Email is required")]
            [EmailAddress(ErrorMessage = "Invalid email address")]
            [Display(Name = "Email")]
            public string Email { get; set; } = string.Empty;

            public string? ReCaptchaToken { get; set; }
        }

        public void OnGet()
        {
            ReCaptchaSiteKey = _configuration["ReCaptcha:SiteKey"];
        }

        public async Task<IActionResult> OnPostAsync()
        {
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

            var user = await _userManager.FindByEmailAsync(Input.Email);
            if (user == null)
            {
                // Don't reveal that the user does not exist
                EmailSent = true;
                return Page();
            }

            // Generate password reset token
            var token = await _userManager.GeneratePasswordResetTokenAsync(user);

            // Generate reset link
            var callbackUrl = Url.Page(
                "/Account/ResetPassword",
                pageHandler: null,
                values: new { token = token, email = user.Email },
                protocol: Request.Scheme);

            // Log the password reset request
            await _auditService.LogAsync(user.Id, "PasswordResetRequest", 
                "Password reset requested", true);

            // Send password reset email
            try
            {
                await _emailService.SendPasswordResetEmailAsync(user.Email!, callbackUrl!);
                _logger.LogInformation("Password reset email sent to {Email}", user.Email);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to send password reset email to {Email}", user.Email);
                // Still show success to not reveal if email exists
            }

            EmailSent = true;
            return Page();
        }
    }
}
