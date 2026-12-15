console.log("JavaScript connected successfully!");

// Find the search input
const searchInput = document.getElementById("historySearch");

// Find all history table rows
const historyRows = document.querySelectorAll(
    "#recent-activity .history-table tbody tr"
);

// Listen for user input
searchInput.addEventListener("input", function () {

    // Get the text entered by the user
    const searchTerm = searchInput.value.toLowerCase().trim();

    // Check every history row
    historyRows.forEach(function (row) {

        const rowText = row.textContent.toLowerCase();

        // Show matching rows and hide non-matching rows
        const status = row.cells[2].textContent.toLowerCase().trim();

        const isStatusSearch = ["valid", "invalid", "duplicate", "flagged"].includes(searchTerm);

        if (
            (isStatusSearch && status === searchTerm) ||
            (!isStatusSearch && rowText.includes(searchTerm))
        ) {
            row.style.display = "";
        } else {
            row.style.display = "none";
        }

    });

});
// ===== IP RESULT NOTIFICATIONS =====

const resultMessage = document.getElementById("resultMessage");

if (resultMessage) {

    const message = resultMessage.textContent;

    if (message.includes("valid IP address")) {
        resultMessage.classList.add("success-message");
    }
    else if (message.includes("Invalid IP format")) {
        resultMessage.classList.add("error-message");
    }

}
// ===== IP CHECKER MODE SWITCH =====

const singleModeBtn = document.getElementById("single-mode-btn");
const bulkModeBtn = document.getElementById("bulk-mode-btn");

const singleIpForm = document.getElementById("single-ip-form");
const bulkIpForm = document.getElementById("bulk-ip-form");

// Default mode: Single IP
singleModeBtn.classList.add("active");

bulkModeBtn.addEventListener("click", function () {
    singleIpForm.style.display = "none";
    bulkIpForm.style.display = "block";

    singleModeBtn.classList.remove("active");
    bulkModeBtn.classList.add("active");
    singleModeBtn.setAttribute("aria-pressed", "false");
    bulkModeBtn.setAttribute("aria-pressed", "true");
});

singleModeBtn.addEventListener("click", function () {
    bulkIpForm.style.display = "none";
    singleIpForm.style.display = "block";

    bulkModeBtn.classList.remove("active");
    singleModeBtn.classList.add("active");
    bulkModeBtn.setAttribute("aria-pressed", "false");
    singleModeBtn.setAttribute("aria-pressed", "true");
});
// ===== DATE SORTING =====

const dateSort = document.getElementById("dateSort");

if (dateSort) {
    dateSort.addEventListener("change", function () {

        const url = new URL(window.location.href);

        url.searchParams.set("sort", dateSort.value);
        url.searchParams.delete("page");

        url.hash = "recent-activity";

        window.location.href = url.toString();

    });
}