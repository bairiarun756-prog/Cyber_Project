/* SecureCloud Auth - Client-Side Enhancements (CSP-Safe External Script) */

document.addEventListener("DOMContentLoaded", () => {
  // 1. Show / Hide Password Toggles
  document.querySelectorAll("[data-toggle-password]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-toggle-password");
      const input = document.getElementById(targetId);
      if (!input) return;
      const isPassword = input.type === "password";
      input.type = isPassword ? "text" : "password";
      btn.textContent = isPassword ? "Hide" : "Show";
      btn.setAttribute("aria-label", isPassword ? "Hide password" : "Show password");
    });
  });

  // 2. Dismissible Flash Alerts
  document.querySelectorAll("[data-dismiss-alert]").forEach((closeBtn) => {
    closeBtn.addEventListener("click", () => {
      const alertBox = closeBtn.closest(".alert");
      if (alertBox) {
        alertBox.remove();
      }
    });
  });

  // 3. Live Password Strength Meter
  const passwordInput = document.querySelector("[data-password-strength]");
  const fillBar = document.getElementById("strength-bar-fill");
  const strengthLabel = document.getElementById("strength-label");

  if (passwordInput && fillBar && strengthLabel) {
    const checks = {
      length: document.getElementById("rule-length"),
      upper: document.getElementById("rule-upper"),
      lower: document.getElementById("rule-lower"),
      digit: document.getElementById("rule-digit"),
      special: document.getElementById("rule-special"),
    };

    const evaluateStrength = () => {
      const value = passwordInput.value || "";
      const results = {
        length: value.length >= 8,
        upper: /[A-Z]/.test(value),
        lower: /[a-z]/.test(value),
        digit: /\d/.test(value),
        special: /[!@#$%^&*(),.?":{}|<>\-_+=\[\]\\/~`';]/.test(value),
      };

      let score = 0;
      Object.entries(results).forEach(([key, passed]) => {
        if (passed) score += 1;
        if (checks[key]) {
          checks[key].classList.toggle("met", passed);
        }
      });

      const percentage = (score / 5) * 100;
      fillBar.style.width = `${percentage}%`;

      if (value.length === 0) {
        strengthLabel.textContent = "Password strength: Enter a password";
        fillBar.style.backgroundColor = "#cbd5e1";
      } else if (score <= 2) {
        strengthLabel.textContent = "Password strength: Weak";
        fillBar.style.backgroundColor = "#dc2626";
      } else if (score <= 4) {
        strengthLabel.textContent = "Password strength: Moderate";
        fillBar.style.backgroundColor = "#d97706";
      } else {
        strengthLabel.textContent = "Password strength: Strong";
        fillBar.style.backgroundColor = "#059669";
      }
    };

    passwordInput.addEventListener("input", evaluateStrength);
    evaluateStrength();
  }

  // 3b. Confirm Password Match Indicator
  const confirmInput = document.getElementById("confirm_password");
  const matchHint = document.getElementById("confirm-match-hint");
  if (passwordInput && confirmInput && matchHint) {
    const checkMatch = () => {
      if (!confirmInput.value) {
        matchHint.textContent = "";
        return;
      }
      if (passwordInput.value === confirmInput.value) {
        matchHint.textContent = "Passwords match";
        matchHint.style.color = "#059669";
      } else {
        matchHint.textContent = "Passwords do not match";
        matchHint.style.color = "#dc2626";
      }
    };
    passwordInput.addEventListener("input", checkMatch);
    confirmInput.addEventListener("input", checkMatch);
  }

  // 4. OTP Resend Cooldown & Expiry Countdowns
  const expiryEl = document.getElementById("otp-expiry-countdown");
  if (expiryEl) {
    let expSecs = parseInt(expiryEl.getAttribute("data-expiry") || "0", 10);
    const tickExpiry = () => {
      if (expSecs <= 0) {
        expiryEl.textContent = "Expired";
        expiryEl.style.color = "#dc2626";
        return;
      }
      const mins = Math.floor(expSecs / 60);
      const secs = String(expSecs % 60).padStart(2, "0");
      expiryEl.textContent = `${mins}:${secs}`;
      expSecs -= 1;
      setTimeout(tickExpiry, 1000);
    };
    tickExpiry();
  }

  const cooldownBtn = document.getElementById("resend-otp-btn");
  if (cooldownBtn) {
    let remaining = parseInt(cooldownBtn.getAttribute("data-cooldown") || "0", 10);
    const updateResendButton = () => {
      if (remaining > 0) {
        cooldownBtn.disabled = true;
        cooldownBtn.textContent = `Resend OTP (${remaining}s)`;
        remaining -= 1;
        setTimeout(updateResendButton, 1000);
      } else {
        cooldownBtn.disabled = false;
        cooldownBtn.textContent = "Resend OTP";
      }
    };
    if (remaining > 0) {
      updateResendButton();
    }
  }

  // 5. Mobile Dashboard Sidebar Toggle
  const sidebarToggle = document.getElementById("mobile-sidebar-toggle");
  const sidebar = document.getElementById("dashboard-sidebar");
  if (sidebarToggle && sidebar) {
    sidebarToggle.addEventListener("click", () => {
      sidebar.classList.toggle("open");
    });
  }
});
