using System.Text.Json;

namespace FreshFarmMarket.Services
{
    public interface IReCaptchaService
    {
        Task<bool> ValidateTokenAsync(string token);
    }

    public class ReCaptchaService : IReCaptchaService
    {
        private readonly HttpClient _httpClient;
        private readonly string _secretKey;
        private readonly ILogger<ReCaptchaService> _logger;

        public ReCaptchaService(IConfiguration configuration, HttpClient httpClient, ILogger<ReCaptchaService> logger)
        {
            _httpClient = httpClient;
            _secretKey = configuration["ReCaptcha:SecretKey"] ?? "";
            _logger = logger;
        }

        public async Task<bool> ValidateTokenAsync(string token)
        {
            if (string.IsNullOrEmpty(token) || string.IsNullOrEmpty(_secretKey))
            {
                _logger.LogWarning("ReCaptcha token or secret key is empty");
                return false;
            }

            try
            {
                var response = await _httpClient.PostAsync(
                    $"https://www.google.com/recaptcha/api/siteverify?secret={_secretKey}&response={token}",
                    null);

                if (!response.IsSuccessStatusCode)
                {
                    _logger.LogWarning("ReCaptcha verification request failed with status {StatusCode}", response.StatusCode);
                    return false;
                }

                var jsonResponse = await response.Content.ReadAsStringAsync();
                var result = JsonSerializer.Deserialize<ReCaptchaResponse>(jsonResponse);

                if (result == null)
                    return false;

                // For reCAPTCHA v3, check score (0.0 - 1.0, higher is better)
                // Typically, 0.5 is a good threshold
                return result.success && result.score >= 0.5;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error validating reCAPTCHA token");
                return false;
            }
        }

        private class ReCaptchaResponse
        {
            public bool success { get; set; }
            public double score { get; set; }
            public string? action { get; set; }
            public DateTime challenge_ts { get; set; }
            public string? hostname { get; set; }
        }
    }
}
