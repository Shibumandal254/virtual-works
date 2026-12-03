const form = document.querySelector("#login-form");
const statusMessage = document.querySelector("#status");
const signedInPanel = document.querySelector("#signed-in");
const submitButton = form.querySelector("button");

function showStatus(message, state) {
  statusMessage.textContent = message;
  statusMessage.dataset.state = state;
}

function showAuthenticated(authenticated) {
  form.classList.toggle("hidden", authenticated);
  signedInPanel.classList.toggle("hidden", !authenticated);
}

async function updateSession() {
  const response = await fetch("/api/session");
  if (!response.ok) throw new Error("Could not check the sign-in session.");
  const result = await response.json();
  showAuthenticated(result.authenticated);
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  submitButton.disabled = true;
  showStatus("Checking credentials...", "");

  try {
    const response = await fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: form.elements.username.value,
        password: form.elements.password.value
      })
    });
    const result = await response.json();
    if (response.ok) {
      form.elements.password.value = "";
      showAuthenticated(true);
      showStatus(result.message, "success");
      return;
    }

    if (response.status === 429) {
      showStatus(`${result.error} (${result.retry_after} seconds)`, "error");
    } else if (Number.isInteger(result.remaining_attempts)) {
      const attempts = result.remaining_attempts;
      showStatus(
        `${result.error} ${attempts} attempt${attempts === 1 ? "" : "s"} remaining.`,
        "error"
      );
    } else {
      showStatus(result.error || "Could not sign in.", "error");
    }
  } catch (error) {
    showStatus(error.message || "Could not contact the login server.", "error");
  } finally {
    submitButton.disabled = false;
  }
});

document.querySelector("#logout-button").addEventListener("click", async () => {
  try {
    const response = await fetch("/api/logout", { method: "POST" });
    if (!response.ok) throw new Error("Could not sign out.");
    showAuthenticated(false);
    showStatus("You have signed out.", "success");
  } catch (error) {
    showStatus(error.message || "Could not contact the login server.", "error");
  }
});

updateSession().catch((error) => showStatus(error.message, "error"));
