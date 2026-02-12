using FreshFarmMarket.Models;
using FreshFarmMarket.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace FreshFarmMarket.Pages
{
    [Authorize]
    public class IndexModel : PageModel
    {
        private readonly ILogger<IndexModel> _logger;
        private readonly UserManager<ApplicationUser> _userManager;
        private readonly IEncryptionService _encryptionService;
        private readonly ISessionService _sessionService;

        public IndexModel(
            ILogger<IndexModel> logger,
            UserManager<ApplicationUser> userManager,
            IEncryptionService encryptionService,
            ISessionService sessionService)
        {
            _logger = logger;
            _userManager = userManager;
            _encryptionService = encryptionService;
            _sessionService = sessionService;
        }

        public ApplicationUser? CurrentUser { get; set; }
        public string? DecryptedCreditCard { get; set; }
        public bool SessionExpired { get; set; }
        public bool MultipleLoginDetected { get; set; }

        public async Task<IActionResult> OnGetAsync()
        {
            var userId = HttpContext.Session.GetString("UserId");
            var sessionId = HttpContext.Session.GetString("SessionId");

            // Validate session
            if (!string.IsNullOrEmpty(userId) && !string.IsNullOrEmpty(sessionId))
            {
                var isValidSession = await _sessionService.ValidateSessionAsync(userId, sessionId);
                if (!isValidSession)
                {
                    SessionExpired = true;
                    return RedirectToPage("/Account/Login");
                }

                // Update session activity
                await _sessionService.UpdateSessionActivityAsync(sessionId);

                // Check for multiple login detection
                var user = await _userManager.FindByIdAsync(userId);
                if (user != null && user.CurrentSessionId != sessionId)
                {
                    MultipleLoginDetected = true;
                }
            }

            CurrentUser = await _userManager.GetUserAsync(User);
            if (CurrentUser != null)
            {
                // Decrypt credit card for display (full number)
                DecryptedCreditCard = _encryptionService.Decrypt(CurrentUser.CreditCardNo);
                
                // Format credit card with spaces for readability (e.g., 1234 5678 9012 3456)
                if (!string.IsNullOrEmpty(DecryptedCreditCard) && DecryptedCreditCard.Length >= 12)
                {
                    DecryptedCreditCard = FormatCreditCard(DecryptedCreditCard);
                }
            }

            return Page();
        }

        private string FormatCreditCard(string cardNumber)
        {
            // Remove any existing spaces or dashes
            var cleaned = cardNumber.Replace(" ", "").Replace("-", "");
            
            // Format as groups of 4 digits (e.g., 1234 5678 9012 3456)
            var formatted = string.Join(" ", 
                Enumerable.Range(0, (int)Math.Ceiling(cleaned.Length / 4.0))
                    .Select(i => cleaned.Substring(i * 4, Math.Min(4, cleaned.Length - i * 4))));
            
            return formatted;
        }
    }
}
