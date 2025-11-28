// footer.js
document.addEventListener("DOMContentLoaded", () => {
    const footer = document.querySelector("footer");

    // --- 🕒 Live Year Update ---
    const yearSpan = document.createElement("span");
    const currentYear = new Date().getFullYear();
    yearSpan.textContent = ` ${currentYear}`;
    footer.querySelector("p").appendChild(yearSpan);

    // --- 📅 Show live date and time ---
    const timeDiv = document.createElement("div");
    timeDiv.id = "live-time";
    timeDiv.style.marginTop = "8px";
    timeDiv.style.fontSize = "14px";
    timeDiv.style.color = "#ccc";
    footer.appendChild(timeDiv);

    function updateTime() {
        const now = new Date();
        timeDiv.textContent = `Current Time: ${now.toLocaleTimeString()}`;
    }
    updateTime();
    setInterval(updateTime, 1000); // Update every second

    // --- 🔼 Back to Top Button ---
    const backToTopBtn = document.createElement("button");
    backToTopBtn.textContent = "⬆ Back to Top";
    backToTopBtn.id = "backToTop";
    backToTopBtn.style.position = "fixed";
    backToTopBtn.style.bottom = "20px";
    backToTopBtn.style.right = "20px";
    backToTopBtn.style.background = "#007BFF";
    backToTopBtn.style.color = "#fff";
    backToTopBtn.style.border = "none";
    backToTopBtn.style.padding = "10px 15px";
    backToTopBtn.style.borderRadius = "8px";
    backToTopBtn.style.cursor = "pointer";
    backToTopBtn.style.display = "none";
    backToTopBtn.style.boxShadow = "0 2px 5px rgba(0,0,0,0.3)";
    document.body.appendChild(backToTopBtn);

    // Show button when scrolling
    window.addEventListener("scroll", () => {
        if (window.scrollY > 250) {
            backToTopBtn.style.display = "block";
        } else {
            backToTopBtn.style.display = "none";
        }
    });

    // Smooth scroll to top
    backToTopBtn.addEventListener("click", () => {
        window.scrollTo({ top: 0, behavior: "smooth" });
    });

    // --- 💬 Interactive Footer Animation ---
    footer.addEventListener("mouseenter", () => {
        footer.style.backgroundColor = "#222";
        footer.style.transition = "background-color 0.5s ease";
    });

    footer.addEventListener("mouseleave", () => {
        footer.style.backgroundColor = "#333";
    });

    // --- 🌐 Display System Info ---
    const sysInfo = document.createElement("div");
    sysInfo.innerHTML = `<small>Student Verification System | Flask + MongoDB</small>`;
    sysInfo.style.marginTop = "5px";
    sysInfo.style.color = "#aaa";
    footer.appendChild(sysInfo);
});
