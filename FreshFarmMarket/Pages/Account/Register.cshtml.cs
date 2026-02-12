using FreshFarmMarket.Data;
using FreshFarmMarket.Models;
using FreshFarmMarket.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using System.ComponentModel.DataAnnotations;
using System.Text.Encodings.Web;
using System.Text.RegularExpressions;

namespace FreshFarmMarket.Pages.Account
{
    [AllowAnonymous]
    public class RegisterModel : PageModel
    {
        private readonly UserManager<ApplicationUser> _userManager;
        private readonly SignInManager<ApplicationUser> _signInManager;
        private readonly IEncryptionService _encryptionService;
        private readonly IAuditService _auditService;
        private readonly IReCaptchaService _reCaptchaService;
        private readonly IWebHostEnvironment _environment;
        private readonly IConfiguration _configuration;
        private readonly AuthDbContext _context;

        public RegisterModel(
            UserManager<ApplicationUser> userManager,
            SignInManager<ApplicationUser> signInManager,
            IEncryptionService encryptionService,
            IAuditService auditService,
            IReCaptchaService reCaptchaService,
            IWebHostEnvironment environment,
            IConfiguration configuration,
            AuthDbContext context)
        {
            _userManager = userManager;
            _signInManager = signInManager;
            _encryptionService = encryptionService;
            _auditService = auditService;
            _reCaptchaService = reCaptchaService;
            _environment = environment;
            _configuration = configuration;
            _context = context;
        }

        [BindProperty]
        public InputModel Input { get; set; } = new();

        public string? ReCaptchaSiteKey { get; set; }

        public class InputModel
        {
            [Required(ErrorMessage = "Full name is required")]
            [StringLength(100, ErrorMessage = "Full name cannot exceed 100 characters")]
            [Display(Name = "Full Name")]
            public string FullName { get; set; } = string.Empty;

            [Required(ErrorMessage = "Credit card number is required")]
            [RegularExpression(@"^[\d\s-]{13,19}$", ErrorMessage = "Invalid credit card format")]
            [Display(Name = "Credit Card Number")]
            public string CreditCardNo { get; set; } = string.Empty;

            [Required(ErrorMessage = "Gender is required")]
            [Display(Name = "Gender")]
            public string Gender { get; set; } = string.Empty;

            [Required(ErrorMessage = "Mobile number is required")]
            [RegularExpression(@"^\+?[\d\s-]{8,15}$", ErrorMessage = "Invalid mobile number format")]
            [Display(Name = "Mobile Number")]
            public string MobileNo { get; set; } = string.Empty;

            [Required(ErrorMessage = "Delivery address is required")]
            [StringLength(500, ErrorMessage = "Delivery address cannot exceed 500 characters")]
            [Display(Name = "Delivery Address")]
            public string DeliveryAddress { get; set; } = string.Empty;

            [Required(ErrorMessage = "Email is required")]
            [EmailAddress(ErrorMessage = "Invalid email address")]
            [Display(Name = "Email")]
            public string Email { get; set; } = string.Empty;

            [Required(ErrorMessage = "Password is required")]
            [StringLength(100, MinimumLength = 12, ErrorMessage = "Password must be at least 12 characters")]
            [DataType(DataType.Password)]
            [Display(Name = "Password")]
            public string Password { get; set; } = string.Empty;

            [Required(ErrorMessage = "Confirm password is required")]
            [DataType(DataType.Password)]
            [Compare("Password", ErrorMessage = "Passwords do not match")]
            [Display(Name = "Confirm Password")]
            public string ConfirmPassword { get; set; } = string.Empty;

            [Display(Name = "Photo (JPG only)")]
            public IFormFile? Photo { get; set; }

            [StringLength(500, ErrorMessage = "About Me cannot exceed 500 characters")]
            [Display(Name = "About Me")]
            public string? AboutMe { get; set; }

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

            // Server-side password validation
            if (!ValidatePasswordStrength(Input.Password))
            {
                ModelState.AddModelError("Input.Password", 
                    "Password must be at least 12 characters and contain uppercase, lowercase, number, and special character.");
                return Page();
            }

            // Check for duplicate email
            var existingUser = await _userManager.FindByEmailAsync(Input.Email);
            if (existingUser != null)
            {
                ModelState.AddModelError("Input.Email", "This email is already registered.");
                return Page();
            }

            // Validate and save photo
            string? photoPath = null;
            if (Input.Photo != null)
            {
                var validationResult = ValidatePhoto(Input.Photo);
                if (!validationResult.IsValid)
                {
                    ModelState.AddModelError("Input.Photo", validationResult.ErrorMessage!);
                    return Page();
                }

                photoPath = await SavePhotoAsync(Input.Photo);
            }

            // Sanitize inputs
            var sanitizedFullName = HtmlEncoder.Default.Encode(Input.FullName);
            var sanitizedMobileNo = SanitizeMobileNumber(Input.MobileNo);
            var sanitizedDeliveryAddress = HtmlEncoder.Default.Encode(Input.DeliveryAddress);
            var sanitizedAboutMe = Input.AboutMe != null ? HtmlEncoder.Default.Encode(Input.AboutMe) : null;

            // Encrypt sensitive data
            var encryptedCreditCard = _encryptionService.Encrypt(SanitizeCreditCard(Input.CreditCardNo));

            var user = new ApplicationUser
            {
                UserName = Input.Email,
                Email = Input.Email,
                FullName = sanitizedFullName,
                CreditCardNo = encryptedCreditCard,
                Gender = Input.Gender,
                MobileNo = sanitizedMobileNo,
                DeliveryAddress = sanitizedDeliveryAddress,
                PhotoPath = photoPath,
                AboutMe = sanitizedAboutMe,
                CreatedAt = DateTime.UtcNow,
                LastPasswordChangeAt = DateTime.UtcNow,
                EmailConfirmed = true
            };

            var result = await _userManager.CreateAsync(user, Input.Password);

            if (result.Succeeded)
            {
                // Save password to history
                var passwordHistory = new PasswordHistory
                {
                    UserId = user.Id,
                    PasswordHash = user.PasswordHash!,
                    CreatedAt = DateTime.UtcNow
                };
                _context.PasswordHistories.Add(passwordHistory);
                await _context.SaveChangesAsync();

                // Log registration
                await _auditService.LogAsync(user.Id, "Registration", "User registered successfully", true);

                // Sign in user
                await _signInManager.SignInAsync(user, isPersistent: false);

                return RedirectToPage("/Index");
            }

            foreach (var error in result.Errors)
            {
                ModelState.AddModelError(string.Empty, error.Description);
            }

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

        private (bool IsValid, string? ErrorMessage) ValidatePhoto(IFormFile photo)
        {
            var allowedExtensions = new[] { ".jpg", ".jpeg" };
            var extension = Path.GetExtension(photo.FileName).ToLowerInvariant();

            if (!allowedExtensions.Contains(extension))
            {
                return (false, "Only JPG files are allowed.");
            }

            if (photo.ContentType != "image/jpeg")
            {
                return (false, "Invalid file type. Only JPEG images are allowed.");
            }

            // Check file size (max 5MB)
            if (photo.Length > 5 * 1024 * 1024)
            {
                return (false, "File size must be less than 5MB.");
            }

            return (true, null);
        }

        private async Task<string> SavePhotoAsync(IFormFile photo)
        {
            var uploadsFolder = Path.Combine(_environment.WebRootPath, "uploads", "photos");
            Directory.CreateDirectory(uploadsFolder);

            var uniqueFileName = $"{Guid.NewGuid()}{Path.GetExtension(photo.FileName)}";
            var filePath = Path.Combine(uploadsFolder, uniqueFileName);

            using (var fileStream = new FileStream(filePath, FileMode.Create))
            {
                await photo.CopyToAsync(fileStream);
            }

            return $"/uploads/photos/{uniqueFileName}";
        }

        private string SanitizeCreditCard(string creditCard)
        {
            return Regex.Replace(creditCard, @"[\s-]", "");
        }

        private string SanitizeMobileNumber(string mobileNo)
        {
            return Regex.Replace(mobileNo, @"[^\d+]", "");
        }
    }
}
