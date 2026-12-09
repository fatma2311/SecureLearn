/*
 * SecureLearn client-side helpers (Lecture 3: client-side validation).
 *
 * IMPORTANT: this file only improves the user experience. Anyone can switch JavaScript off
 * or send requests with curl, so every rule here is checked AGAIN on the server.
 *
 * Lecture 8 (DOM-based XSS): messages are written with textContent, never innerHTML,
 * so text can never turn into HTML or script.
 * This is an external file because the Content Security Policy blocks inline scripts.
 */
"use strict";

document.addEventListener("DOMContentLoaded", function () {
  // 1) Validate forms marked class="validate" using the HTML attributes the server put on
  //    each input (required, maxlength, minlength, pattern, min, max, type=email).
  document.querySelectorAll("form.validate").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      let firstInvalid = null;
      form.querySelectorAll("input, textarea, select").forEach(function (input) {
        const message = clientMessage(input);
        const holder = input.closest(".field");
        const box = holder ? holder.querySelector(".client-error") : null;
        if (box) {
          box.textContent = message;          // safe: plain text only
        }
        if (message && !firstInvalid) {
          firstInvalid = input;
        }
      });
      if (firstInvalid) {
        event.preventDefault();
        firstInvalid.focus();
      }
    });
  });

  // 2) Ask for confirmation before destructive POST forms (class="confirm" data-confirm="...").
  document.querySelectorAll("form.confirm").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      if (!window.confirm(form.dataset.confirm || "Are you sure?")) {
        event.preventDefault();
      }
    });
  });
});

function clientMessage(input) {
  if (input.type === "file") {
    const maxBytes = parseInt(input.dataset.maxBytes || "0", 10);
    if (input.required && input.files.length === 0) {
      return "Please choose a file.";
    }
    if (maxBytes && input.files.length > 0 && input.files[0].size > maxBytes) {
      return "The file is larger than 10 MB.";
    }
    return "";
  }
  if (input.validity.valid) {
    return "";
  }
  if (input.validity.valueMissing) return "This field is required.";
  if (input.validity.tooLong) return "Too long (maximum " + input.maxLength + " characters).";
  if (input.validity.tooShort) return "Too short (minimum " + input.minLength + " characters).";
  if (input.validity.patternMismatch) return "The format is not valid.";
  if (input.validity.rangeUnderflow) return "Must be at least " + input.min + ".";
  if (input.validity.rangeOverflow) return "Must be at most " + input.max + ".";
  if (input.validity.typeMismatch) return "Please enter a valid value.";
  return "Please check this value.";
}
