using FreshFarmMarket.Data;
using FreshFarmMarket.Models;
using FreshFarmMarket.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using System.ComponentModel.DataAnnotations;
using System.Text.RegularExpressions;

namespace FreshFarmMarket.Pages.Account
{
    [AllowAnonymous]
    public class ResetPasswordModel : PageModel
    {
        private readonly UserManager<ApplicationUser> _userManager;
        private readonly IAuditService _auditService;
        private readonly IConfiguration _configuration;
        private readonly AuthDbContext _context;

        public ResetPasswordModel(
            UserManager<ApplicationUser> userManager,
            IAuditService auditService,
            IConfiguration configuration,
            AuthDbContext context)
        {
            _userManager = userManager;
            _auditService = auditService;
            _configuration = configuration;
            _context = context;
        }

        [BindProperty]
        public InputModel Input { get; set; } = new();

        public bool ResetSuccessful { get; set; }

        public class InputModel
        {
            [Required]
            public string Token { get; set; } = string.Empty;

            [Required]
            [EmailAddress]
            public string Email { get; set; } = string.Empty;

            [Required(ErrorMessage = "New password is required")]
            [StringLength(100, MinimumLength = 12, ErrorMessage = "Password must be at least 12 characters")]
            [DataType(DataType.Password)]
            [Display(Name = "New Password")]
            public string NewPassword { get; set; } = string.Empty;

            [Required(ErrorMessage = "Confirm password is required")]
            [DataType(DataType.Password)]
            [Compare("NewPassword", ErrorMessage = "Passwords do not match")]
            [Display(Name = "Confirm Password")]
            public string ConfirmPassword { get; set; } = string.Empty;
        }

        public IActionResult OnGet(string? token = null, string? email = null)
        {
            if (string.IsNullOrEmpty(token) || string.IsNullOrEmpty(email))
            {
                return RedirectToPage("/Account/ForgotPassword");
            }

            Input.Token = token;
            Input.Email = email;
            return Page();
        }

        public async Task<IActionResult> OnPostAsync()
        {
            if (!ModelState.IsValid)
            {
                return Page();
            }

            var user = await _userManager.FindByEmailAsync(Input.Email);
            if (user == null)
            {
                // Don't reveal that the user does not exist
                ResetSuccessful = true;
                return Page();
            }

            // Server-side password validation
            if (!ValidatePasswordStrength(Input.NewPassword))
            {
                ModelState.AddModelError("Input.NewPassword",
                    "Password must be at least 12 characters and contain uppercase, lowercase, number, and special character.");
                return Page();
            }

            // Check password history
            var passwordHistoryCount = _configuration.GetValue<int>("AccountPolicy:PasswordHistoryCount", 2);
            var recentPasswords = await _context.PasswordHistories
                .Where(p => p.UserId == user.Id)
                .OrderByDescending(p => p.CreatedAt)
                .Take(passwordHistoryCount)
                .ToListAsync();

            foreach (var history in recentPasswords)
            {
                var verifyResult = _userManager.PasswordHasher.VerifyHashedPassword(
                    user, history.PasswordHash, Input.NewPassword);

                if (verifyResult == PasswordVerificationResult.Success)
                {
                    ModelState.AddModelError("Input.NewPassword",
                        $"You cannot reuse any of your last {passwordHistoryCount} passwords.");
                    return Page();
                }
            }

            // Reset password
            var result = await _userManager.ResetPasswordAsync(user, Input.Token, Input.NewPassword);

            if (!result.Succeeded)
            {
                foreach (var error in result.Errors)
                {
                    ModelState.AddModelError(string.Empty, error.Description);
                }
                return Page();
            }

            // Save password to history
            var passwordHistory = new PasswordHistory
            {
                UserId = user.Id,
                PasswordHash = user.PasswordHash!,
                CreatedAt = DateTime.UtcNow
            };
            _context.PasswordHistories.Add(passwordHistory);

            // Update last password change date
            user.LastPasswordChangeAt = DateTime.UtcNow;
            await _userManager.UpdateAsync(user);
            await _context.SaveChangesAsync();

            // Reset lockout if applicable
            await _userManager.SetLockoutEndDateAsync(user, null);
            await _userManager.ResetAccessFailedCountAsync(user);

            // Log password reset
            await _auditService.LogAsync(user.Id, "PasswordReset", 
                "Password reset successfully via email link", true);

            ResetSuccessful = true;
            return Page();
        }

        private bool ValidatePasswordStrength(string password)
        {
            if (password.Length < 12)
                return false;

            if (!Regex.IsMatch(password, @"[a-z]"))
                return false;

            if (!Regex.IsMatch(password, @"[A-Z]"))
                return false;

            if (!Regex.IsMatch(password, @"[0-9]"))
                return false;

            if (!Regex.IsMatch(password, @"[!@#$%^&*(),.?"":{}|<>]"))
                return false;

            return true;
        }
    }
}
