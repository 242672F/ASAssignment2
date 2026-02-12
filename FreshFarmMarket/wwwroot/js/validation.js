// Password strength checker
function checkPasswordStrength(password) {
    let strength = 0;
    let feedback = [];

    if (password.length >= 12) {
        strength += 25;
    } else {
        feedback.push("At least 12 characters required");
    }

    if (/[a-z]/.test(password)) {
        strength += 25;
    } else {
        feedback.push("Add lowercase letters");
    }

    if (/[A-Z]/.test(password)) {
        strength += 25;
    } else {
        feedback.push("Add uppercase letters");
    }

    if (/[0-9]/.test(password)) {
        strength += 12.5;
    } else {
        feedback.push("Add numbers");
    }

    if (/[!@#$%^&*(),.?":{}|<>]/.test(password)) {
        strength += 12.5;
    } else {
        feedback.push("Add special characters (!@#$%^&*(),.?\":{}|<>)");
    }

    return {
        strength: strength,
        feedback: feedback
    };
}

function updatePasswordStrengthUI(inputId, strengthBarId, feedbackId) {
    const password = document.getElementById(inputId).value;
    const result = checkPasswordStrength(password);
    const strengthBar = document.getElementById(strengthBarId);
    const feedbackDiv = document.getElementById(feedbackId);

    // Update progress bar
    strengthBar.style.width = result.strength + '%';

    // Update color based on strength
    if (result.strength < 50) {
        strengthBar.className = 'progress-bar bg-danger';
        strengthBar.textContent = 'Weak';
    } else if (result.strength < 75) {
        strengthBar.className = 'progress-bar bg-warning';
        strengthBar.textContent = 'Fair';
    } else if (result.strength < 100) {
        strengthBar.className = 'progress-bar bg-info';
        strengthBar.textContent = 'Good';
    } else {
        strengthBar.className = 'progress-bar bg-success';
        strengthBar.textContent = 'Strong';
    }

    // Update feedback
    if (result.feedback.length > 0) {
        feedbackDiv.innerHTML = '<ul class="mb-0 small text-muted">' +
            result.feedback.map(f => '<li>' + f + '</li>').join('') +
            '</ul>';
    } else {
        feedbackDiv.innerHTML = '<span class="text-success small">? Password meets all requirements</span>';
    }
}

// Confirm password validation
function validateConfirmPassword(passwordId, confirmPasswordId, feedbackId) {
    const password = document.getElementById(passwordId).value;
    const confirmPassword = document.getElementById(confirmPasswordId).value;
    const feedbackDiv = document.getElementById(feedbackId);

    if (confirmPassword === '') {
        feedbackDiv.innerHTML = '';
        return;
    }

    if (password === confirmPassword) {
        feedbackDiv.innerHTML = '<span class="text-success small">? Passwords match</span>';
    } else {
        feedbackDiv.innerHTML = '<span class="text-danger small">? Passwords do not match</span>';
    }
}

// Credit card validation (basic Luhn algorithm)
function validateCreditCard(cardNumber) {
    const cleaned = cardNumber.replace(/\s|-/g, '');
    if (!/^\d{13,19}$/.test(cleaned)) {
        return false;
    }

    let sum = 0;
    let isEven = false;

    for (let i = cleaned.length - 1; i >= 0; i--) {
        let digit = parseInt(cleaned[i], 10);

        if (isEven) {
            digit *= 2;
            if (digit > 9) {
                digit -= 9;
            }
        }

        sum += digit;
        isEven = !isEven;
    }

    return sum % 10 === 0;
}

// Mobile number validation
function validateMobileNumber(mobileNumber) {
    const cleaned = mobileNumber.replace(/\s|-/g, '');
    return /^\+?\d{8,15}$/.test(cleaned);
}

// Email validation
function validateEmail(email) {
    const emailRegex = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
    return emailRegex.test(email);
}

// File validation (JPG only)
function validateFileUpload(inputId, feedbackId) {
    const input = document.getElementById(inputId);
    const feedbackDiv = document.getElementById(feedbackId);

    if (input.files.length === 0) {
        feedbackDiv.innerHTML = '';
        return true;
    }

    const file = input.files[0];
    const fileName = file.name.toLowerCase();
    const fileType = file.type;

    if (fileType !== 'image/jpeg' && !fileName.endsWith('.jpg') && !fileName.endsWith('.jpeg')) {
        feedbackDiv.innerHTML = '<span class="text-danger small">? Only JPG files are allowed</span>';
        return false;
    }

    // Check file size (max 5MB)
    if (file.size > 5 * 1024 * 1024) {
        feedbackDiv.innerHTML = '<span class="text-danger small">? File size must be less than 5MB</span>';
        return false;
    }

    feedbackDiv.innerHTML = '<span class="text-success small">? Valid file selected</span>';
    return true;
}

// Form submission validation
function validateRegistrationForm() {
    let isValid = true;

    // Validate all fields
    const password = document.getElementById('Password').value;
    const confirmPassword = document.getElementById('ConfirmPassword').value;

    if (password !== confirmPassword) {
        isValid = false;
        alert('Passwords do not match');
    }

    const result = checkPasswordStrength(password);
    if (result.strength < 100) {
        isValid = false;
        alert('Password does not meet all requirements');
    }

    return isValid;
}

// Sanitize input to prevent XSS
function sanitizeInput(input) {
    const div = document.createElement('div');
    div.textContent = input;
    return div.innerHTML;
}
