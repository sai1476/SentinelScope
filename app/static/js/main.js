/**
 * SentinelScope Frontend JavaScript
 * Provides client-side filtering, fast status triage, and user interaction.
 */

document.addEventListener("DOMContentLoaded", () => {
  // Auto-dismiss alerts after 6 seconds
  const flashMessages = document.querySelectorAll(".flash-msg");
  flashMessages.forEach((msg) => {
    setTimeout(() => {
      msg.style.opacity = "0";
      msg.style.transition = "opacity 0.5s ease";
      setTimeout(() => msg.remove(), 500);
    }, 6000);
  });

  // Quick triage selector in alert table
  const statusSelects = document.querySelectorAll(".quick-status-select");
  statusSelects.forEach((select) => {
    select.addEventListener("change", async (e) => {
      const alertId = e.target.getAttribute("data-alert-id");
      const newStatus = e.target.value;
      const originalValue = e.target.getAttribute("data-original-value");

      try {
        const response = await fetch(`/alerts/${alertId}/status`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Requested-With": "XMLHttpRequest",
          },
          body: JSON.stringify({
            status: newStatus,
            note: `Status updated to ${newStatus} via dashboard quick-triage.`,
            author: "SOC Analyst",
          }),
        });

        if (response.ok) {
          e.target.setAttribute("data-original-value", newStatus);
          // Highlight success
          e.target.style.borderColor = "#10b981";
          setTimeout(() => {
            e.target.style.borderColor = "";
          }, 1500);
        } else {
          alert("Failed to update status. Please try again.");
          e.target.value = originalValue;
        }
      } catch (err) {
        console.error("Status update error:", err);
        e.target.value = originalValue;
      }
    });
  });

  // Client-side quick filter on alerts table
  const searchInput = document.getElementById("tableSearchInput");
  if (searchInput) {
    searchInput.addEventListener("input", (e) => {
      const query = e.target.value.toLowerCase().trim();
      const rows = document.querySelectorAll("#alertsTable tbody tr");

      rows.forEach((row) => {
        const text = row.textContent.toLowerCase();
        if (text.includes(query)) {
          row.style.display = "";
        } else {
          row.style.display = "none";
        }
      });
    });
  }
});

function confirmReset() {
  return confirm(
    "Are you sure you want to clear all alerts, batches, and ingested logs? This will reset the demo environment."
  );
}
