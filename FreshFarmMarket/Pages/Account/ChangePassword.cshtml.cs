using FreshFarmMarket.Data;
using FreshFarmMarket.Models;
using FreshFarmMarket.Services;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using System.ComponentModel.DataAnnotations;
using System.Text.RegularExpressions;

namespace FreshFarmMarket.Pages.Account
{
    public class ChangePasswordModel : PageModel
    {
        private readonly UserManager<ApplicationUser> _userManager;
        private readonly SignInManager<ApplicationUser> _signInManager;
        private readonly IAuditService _auditService;
        private readonly IConfiguration _configuration;
        private readonly AuthDbContext _context;

        public ChangePasswordModel(
            UserManager<ApplicationUser> userManager,
            SignInManager<ApplicationUser> signInManager,
            IAuditService auditService,
            IConfiguration configuration,
            AuthDbContext context)
        {
            _userManager = userManager;
            _signInManager = signInManager;
            _auditService = auditService;
            _configuration = configuration;
            _context = context;
        }

        [BindProperty]
        public InputModel Input { get; set; } = new();

        public string? StatusMessage { get; set; }

        public class InputModel
        {
            [Required(ErrorMessage = "Current password is required")]
            [DataType(DataType.Password)]
            [Display(Name = "Current Password")]
            public string CurrentPassword { get; set; } = string.Empty;

            [Required(ErrorMessage = "New password is required")]
            [StringLength(100, MinimumLength = 12, ErrorMessage = "Password must be at least 12 characters")]
            [DataType(DataType.Password)]
            [Display(Name = "New Password")]
            public string NewPassword { get; set; } = string.Empty;

            [Required(ErrorMessage = "Confirm password is required")]
            [DataType(DataType.Password)]
            [Compare("NewPassword", ErrorMessage = "Passwords do not match")]
            [Display(Name = "Confirm New Password")]
            public string ConfirmPassword { get; set; } = string.Empty;
        }

        public void OnGet()
        {
        }

        public async Task<IActionResult> OnPostAsync()
        {
            if (!ModelState.IsValid)
            {
                return Page();
            }

            var user = await _userManager.GetUserAsync(User);
            if (user == null)
            {
                return RedirectToPage("/Account/Login");
            }

            // Check minimum password age
            var minPasswordAgeMinutes = _configuration.GetValue<int>("AccountPolicy:MinPasswordAgeMinutes", 1);
            if (user.LastPasswordChangeAt.HasValue)
            {
                var timeSinceLastChange = DateTime.UtcNow - user.LastPasswordChangeAt.Value;
                if (timeSinceLastChange.TotalMinutes < minPasswordAgeMinutes)
                {
                    var remainingMinutes = minPasswordAgeMinutes - (int)timeSinceLastChange.TotalMinutes;
                    ModelState.AddModelError(string.Empty, 
                        $"You cannot change your password yet. Please wait {remainingMinutes} more minute(s).");
                    return Page();
                }
            }

            // Server-side password validation
            if (!ValidatePasswordStrength(Input.NewPassword))
            {
                ModelState.AddModelError("Input.NewPassword",
                    "Password must be at least 12 characters and contain uppercase, lowercase, number, and special character.");
                return Page();
            }

            // Check password history (prevent reuse of last 2 passwords)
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

            // Also check current password
            var currentPasswordVerify = _userManager.PasswordHasher.VerifyHashedPassword(
                user, user.PasswordHash!, Input.NewPassword);
            if (currentPasswordVerify == PasswordVerificationResult.Success)
            {
                ModelState.AddModelError("Input.NewPassword",
                    "New password cannot be the same as your current password.");
                return Page();
            }

            // Change password
            var result = await _userManager.ChangePasswordAsync(user, Input.CurrentPassword, Input.NewPassword);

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

            // Log password change
            await _auditService.LogAsync(user.Id, "PasswordChange", "User changed password", true);

            // Refresh sign in
            await _signInManager.RefreshSignInAsync(user);

            StatusMessage = "Your password has been changed successfully.";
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
