// Simple interactive features
document.addEventListener("DOMContentLoaded", () => {
    // Flash messages disappear after 4s
    const flashes = document.querySelectorAll(".flash");
    flashes.forEach(flash => {
        setTimeout(() => flash.style.display = "none", 4000);
    });

    // Smooth scrolling for About link
    const aboutLink = document.querySelector('a[href="#about"]');
    if(aboutLink){
        aboutLink.addEventListener("click", e => {
            e.preventDefault();
            document.querySelector("#about").scrollIntoView({behavior: "smooth"});
        });
    }
});

document.addEventListener("DOMContentLoaded", () => {
    const buttons = document.querySelectorAll(".login-options .btn");
    buttons.forEach(button => {
        button.addEventListener("mouseenter", () => {
            button.style.boxShadow = "0 0 15px rgba(26, 4, 4, 0.8)";
        });
        button.addEventListener("mouseleave", () => {
            button.style.boxShadow = "none";
        });
    });
});
