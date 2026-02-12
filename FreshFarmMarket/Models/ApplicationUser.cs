using Microsoft.AspNetCore.Identity;
using System.ComponentModel.DataAnnotations;

namespace FreshFarmMarket.Models
{
    public class ApplicationUser : IdentityUser
    {
        [Required]
        [StringLength(100)]
        public string FullName { get; set; } = string.Empty;

        [Required]
        public string CreditCardNo { get; set; } = string.Empty; // Encrypted

        [Required]
        [StringLength(10)]
        public string Gender { get; set; } = string.Empty;

        [Required]
        [StringLength(20)]
        public string MobileNo { get; set; } = string.Empty;

        [Required]
        [StringLength(500)]
        public string DeliveryAddress { get; set; } = string.Empty;

        public string? PhotoPath { get; set; }

        [StringLength(500)]
        public string? AboutMe { get; set; }

        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

        public DateTime? LastPasswordChangeAt { get; set; }

        public DateTime? LastLoginAt { get; set; }

        public string? CurrentSessionId { get; set; }

        public bool IsActive { get; set; } = true;
    }
}
