// Enhanced authentication functionality with security animations
document.addEventListener('DOMContentLoaded', function() {
    // Initialize security background
    initializeSecurityBackground();
    
    // Enhanced form validation with animations
    const forms = document.querySelectorAll('form');
    forms.forEach(form => {
        form.addEventListener('submit', function(e) {
            if (!validateForm(this)) {
                e.preventDefault();
                showSecurityNotification('Please check the form for errors.', 'error');
                animateFormError(this);
            }
        });
        
        // Real-time validation with debouncing
        const inputs = form.querySelectorAll('input[required]');
        inputs.forEach(input => {
            input.addEventListener('blur', function() {
                validateField(this);
            });
            
            // Add input animation
            input.addEventListener('focus', function() {
                this.parentElement.classList.add('field-focused');
            });
            
            input.addEventListener('blur', function() {
                this.parentElement.classList.remove('field-focused');
            });
        });
    });

    // Enhanced password strength with real-time feedback
    const passwordInputs = document.querySelectorAll('input[type="password"]');
    passwordInputs.forEach(input => {
        if (input.id === 'password' || input.id === 'new_password') {
            input.addEventListener('input', debounce(function() {
                checkPasswordStrength(this.value);
                animatePasswordStrength(this.value);
            }, 300));
        }
    });

    // Password confirmation with visual feedback
    const password = document.getElementById('password');
    const confirmPassword = document.getElementById('confirm_password');
    
    if (password && confirmPassword) {
        confirmPassword.addEventListener('input', debounce(function() {
            validatePasswordMatch(password.value, this.value);
        }, 300));
    }

    // Initialize security tips
    initializeSecurityTips();
    
    // Session security monitoring
    initializeSessionSecurity();
});

// Enhanced form validation with animations
function validateForm(form) {
    const inputs = form.querySelectorAll('input[required]');
    let isValid = true;
    
    inputs.forEach(input => {
        if (!validateField(input)) {
            isValid = false;
        }
    });
    
    return isValid;
}

function validateField(input) {
    const value = input.value.trim();
    const fieldGroup = input.parentElement;
    let isValid = true;
    
    // Remove existing error
    const existingError = fieldGroup.querySelector('.field-error');
    if (existingError) {
        existingError.remove();
    }
    fieldGroup.classList.remove('field-error');
    
    // Basic required validation
    if (!value) {
        showFieldError(fieldGroup, 'This field is required');
        isValid = false;
    }
    
    // Email validation
    if (input.type === 'email' && value) {
        const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
        if (!emailRegex.test(value)) {
            showFieldError(fieldGroup, 'Please enter a valid email address');
            isValid = false;
        }
    }
    
    // Password validation
    if (input.type === 'password' && input.id === 'password' && value) {
        if (value.length < 6) {
            showFieldError(fieldGroup, 'Password must be at least 6 characters');
            isValid = false;
        }
    }
    
    if (isValid) {
        fieldGroup.classList.add('field-valid');
        setTimeout(() => {
            fieldGroup.classList.remove('field-valid');
        }, 2000);
    }
    
    return isValid;
}

function showFieldError(fieldGroup, message) {
    fieldGroup.classList.add('field-error');
    
    const errorElement = document.createElement('div');
    errorElement.className = 'field-error-message security-alert';
    errorElement.innerHTML = `
        <i class="fas fa-exclamation-triangle mr-2"></i>
        ${message}
    `;
    
    fieldGroup.appendChild(errorElement);
    
    // Add shake animation
    fieldGroup.style.animation = 'none';
    setTimeout(() => {
        fieldGroup.style.animation = 'fieldShake 0.5s ease';
    }, 10);
}

// Enhanced password strength checker with visual feedback
function checkPasswordStrength(password) {
    const strengthIndicator = document.getElementById('password-strength');
    const feedbackElement = document.getElementById('password-feedback');
    
    if (!strengthIndicator || !feedbackElement) return;

    let strength = 0;
    let feedback = [];
    const requirements = {
        length: password.length >= 8,
        lowercase: /[a-z]/.test(password),
        uppercase: /[A-Z]/.test(password),
        numbers: /[0-9]/.test(password),
        special: /[^A-Za-z0-9]/.test(password)
    };

    // Calculate strength
    Object.values(requirements).forEach(met => {
        if (met) strength++;
    });

    // Generate feedback
    if (!requirements.length) feedback.push('At least 8 characters');
    if (!requirements.lowercase) feedback.push('One lowercase letter');
    if (!requirements.uppercase) feedback.push('One uppercase letter');
    if (!requirements.numbers) feedback.push('One number');
    if (!requirements.special) feedback.push('One special character');

    // Update UI
    const strengthConfig = {
        0: { class: 'strength-0', text: 'Very Weak', color: 'text-red-500' },
        1: { class: 'strength-1', text: 'Weak', color: 'text-red-500' },
        2: { class: 'strength-2', text: 'Fair', color: 'text-yellow-500' },
        3: { class: 'strength-3', text: 'Good', color: 'text-blue-500' },
        4: { class: 'strength-4', text: 'Strong', color: 'text-green-500' },
        5: { class: 'strength-5', text: 'Very Strong', color: 'text-green-600' }
    };

    const config = strengthConfig[strength] || strengthConfig[0];
    
    strengthIndicator.className = `password-strength-bar ${config.class}`;
    strengthIndicator.style.width = `${(strength / 5) * 100}%`;
    
    feedbackElement.innerHTML = feedback.length > 0 
        ? `Requirements: ${feedback.join(', ')}`
        : '<i class="fas fa-check-circle mr-1"></i> Strong password!';
    feedbackElement.className = `password-feedback ${config.color} text-sm mt-2 transition-all duration-300`;
}

function animatePasswordStrength(password) {
    const container = document.querySelector('.password-strength-container');
    if (!container) return;
    
    if (password.length > 0) {
        container.style.opacity = '1';
        container.style.transform = 'scaleY(1)';
    } else {
        container.style.opacity = '0';
        container.style.transform = 'scaleY(0)';
    }
}

// Password match validation with visual feedback
function validatePasswordMatch(password, confirmPassword) {
    const confirmField = document.getElementById('confirm_password').parentElement;
    const errorElement = confirmField.querySelector('.field-error-message');
    
    if (errorElement) {
        errorElement.remove();
    }
    
    if (password !== confirmPassword && confirmPassword.length > 0) {
        confirmField.classList.add('field-error');
        const mismatchError = document.createElement('div');
        mismatchError.className = 'field-error-message security-alert';
        mismatchError.innerHTML = `
            <i class="fas fa-exclamation-triangle mr-2"></i>
            Passwords do not match
        `;
        confirmField.appendChild(mismatchError);
        return false;
    } else {
        confirmField.classList.remove('field-error');
        if (password === confirmPassword && confirmPassword.length > 0) {
            confirmField.classList.add('field-valid');
            setTimeout(() => {
                confirmField.classList.remove('field-valid');
            }, 2000);
        }
        return true;
    }
}

// Enhanced notification system
function showSecurityNotification(message, type = 'info', duration = 5000) {
    // Remove existing notifications of same type
    const existingNotifications = document.querySelectorAll('.security-notification');
    existingNotifications.forEach(notification => {
        if (notification.dataset.type === type) {
            notification.remove();
        }
    });

    const notification = document.createElement('div');
    notification.className = `security-notification ${type}`;
    notification.dataset.type = type;
    
    const icons = {
        success: 'check-circle',
        error: 'exclamation-triangle',
        warning: 'exclamation-circle',
        info: 'info-circle'
    };
    
    notification.innerHTML = `
        <div class="flex items-center">
            <i class="fas fa-${icons[type]} mr-3 text-lg"></i>
            <div class="flex-1">
                <p class="font-semibold">${type.charAt(0).toUpperCase() + type.slice(1)}</p>
                <p class="text-sm opacity-90">${message}</p>
            </div>
            <button onclick="this.parentElement.parentElement.remove()" class="ml-4 opacity-70 hover:opacity-100 transition-opacity">
                <i class="fas fa-times"></i>
            </button>
        </div>
    `;
    
    document.body.appendChild(notification);
    
    // Auto-remove after duration
    setTimeout(() => {
        if (notification.parentElement) {
            notification.style.animation = 'slideInRight 0.5s cubic-bezier(0.4, 0, 0.2, 1) reverse';
            setTimeout(() => notification.remove(), 500);
        }
    }, duration);
}

// Security background initialization
function initializeSecurityBackground() {
    const background = document.createElement('div');
    background.className = 'cyber-background';
    document.body.appendChild(background);
}

// Security tips initialization
function initializeSecurityTips() {
    const loginForm = document.querySelector('form[action*="login"]');
    const signupForm = document.querySelector('form[action*="signup"]');
    
    const tips = {
        login: [
            'Use a unique password for this account',
            'Enable two-factor authentication if available',
            'Verify the website URL before entering credentials',
            'Never share your password with anyone'
        ],
        signup: [
            'Create a strong, unique password',
            'Use a combination of letters, numbers, and symbols',
            'Avoid using personal information in passwords',
            'Consider using a password manager'
        ]
    };
    
    if (loginForm && !document.getElementById('security-tips')) {
        addSecurityTips(loginForm, tips.login);
    }
    
    if (signupForm && !document.getElementById('security-tips')) {
        addSecurityTips(signupForm, tips.signup);
    }
}

function addSecurityTips(form, tips) {
    const tipsContainer = document.createElement('div');
    tipsContainer.id = 'security-tips';
    tipsContainer.className = 'security-tips';
    
    tipsContainer.innerHTML = `
        <h3>
            <i class="fas fa-shield-alt"></i>
            Security Tips
        </h3>
        <ul>
            ${tips.map(tip => `<li>${tip}</li>`).join('')}
        </ul>
    `;
    
    form.parentNode.insertBefore(tipsContainer, form.nextSibling);
}

// Session security monitoring
function initializeSessionSecurity() {
    let inactivityTime = 0;
    const warningTime = 10 * 60; // 10 minutes
    const logoutTime = 15 * 60; // 15 minutes
    
    const interval = setInterval(() => {
        inactivityTime++;
        
        if (inactivityTime === warningTime) {
            showSessionWarning();
        }
        
        if (inactivityTime >= logoutTime) {
            logoutUser();
            clearInterval(interval);
        }
    }, 1000);
    
    // Reset timer on user activity
    const events = ['mousedown', 'mousemove', 'keypress', 'scroll', 'touchstart'];
    events.forEach(event => {
        document.addEventListener(event, () => {
            inactivityTime = 0;
        }, { passive: true });
    });
}

function showSessionWarning() {
    showSecurityNotification(
        'Your session will expire in 5 minutes due to inactivity.',
        'warning',
        10000
    );
}

function logoutUser() {
    showSecurityNotification('Session expired. Please log in again.', 'info');
    setTimeout(() => {
        window.location.href = '/logout';
    }, 2000);
}

// Utility functions
function debounce(func, wait) {
    let timeout;
    return function executedFunction(...args) {
        const later = () => {
            clearTimeout(timeout);
            func(...args);
        };
        clearTimeout(timeout);
        timeout = setTimeout(later, wait);
    };
}

function animateFormError(form) {
    form.style.animation = 'none';
    setTimeout(() => {
        form.style.animation = 'fieldShake 0.5s ease';
    }, 10);
}

// Add CSS for new animations
const style = document.createElement('style');
style.textContent = `
    @keyframes fieldShake {
        0%, 100% { transform: translateX(0); }
        25% { transform: translateX(-5px); }
        75% { transform: translateX(5px); }
    }
    
    .field-error {
        border-color: #ef4444 !important;
    }
    
    .field-valid {
        border-color: #10b981 !important;
    }
    
    .field-error-message {
        color: #dc2626;
        font-size: 0.75rem;
        margin-top: 0.25rem;
        animation: fadeInUp 0.3s ease;
    }
    
    .security-alert {
        background: rgba(239, 68, 68, 0.05);
        padding: 0.5rem;
        border-radius: 0.375rem;
        border-left: 3px solid #ef4444;
    }
    
    .field-focused {
        transform: translateY(-1px);
    }
    
    .strength-0 { background: linear-gradient(90deg, #ef4444, #f87171); }
    .strength-1 { background: linear-gradient(90deg, #ef4444, #f59e0b); }
    .strength-2 { background: linear-gradient(90deg, #f59e0b, #f59e0b); }
    .strength-3 { background: linear-gradient(90deg, #3b82f6, #3b82f6); }
    .strength-4 { background: linear-gradient(90deg, #10b981, #10b981); }
    .strength-5 { background: linear-gradient(90deg, #047857, #10b981); }
`;
document.head.appendChild(style);