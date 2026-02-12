using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using System.Diagnostics;

namespace FreshFarmMarket.Pages.Error
{
    [AllowAnonymous]
    [ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]
    public class StatusCodeModel : PageModel
    {
        public int OriginalStatusCode { get; set; }
        public string? OriginalPath { get; set; }
        public string? RequestId { get; set; }
        public bool ShowRequestId => !string.IsNullOrEmpty(RequestId);
        public string? ErrorTitle { get; set; }
        public string? ErrorMessage { get; set; }
        public string? ErrorIcon { get; set; }

        public void OnGet(int statusCode)
        {
            OriginalStatusCode = statusCode;
            var feature = HttpContext.Features.Get<Microsoft.AspNetCore.Diagnostics.IStatusCodeReExecuteFeature>();
            OriginalPath = feature?.OriginalPath;
            RequestId = Activity.Current?.Id ?? HttpContext.TraceIdentifier;

            switch (statusCode)
            {
                case 404:
                    ErrorTitle = "Page Not Found";
                    ErrorMessage = "Sorry, the page you're looking for doesn't exist or has been moved.";
                    ErrorIcon = "bi-question-circle";
                    break;
                case 403:
                    ErrorTitle = "Access Denied";
                    ErrorMessage = "You don't have permission to access this resource.";
                    ErrorIcon = "bi-shield-x";
                    break;
                case 401:
                    ErrorTitle = "Unauthorized";
                    ErrorMessage = "Please log in to access this page.";
                    ErrorIcon = "bi-lock";
                    break;
                case 500:
                    ErrorTitle = "Server Error";
                    ErrorMessage = "Something went wrong on our end. Please try again later.";
                    ErrorIcon = "bi-exclamation-triangle";
                    break;
                default:
                    ErrorTitle = "Error";
                    ErrorMessage = "An unexpected error occurred.";
                    ErrorIcon = "bi-x-circle";
                    break;
            }
        }
    }
}
