"use strict";
(() => {
  const p = new URLSearchParams(location.search);
  const next = p.get("next");
  if (next && next.startsWith("/") && !next.startsWith("//")) document.getElementById("next").value = next;
  const errors = { token: "That token is not right.", expired: "The form expired. Try again.",
                   wait: "Too many tries. Wait a minute and try again." };
  const e = p.get("error");
  document.getElementById("login-error").textContent = errors[e] || "";
})();
