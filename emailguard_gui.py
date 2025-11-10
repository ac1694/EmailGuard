# emailguard_gui.py
# Simple GUI for EmailGuard using Tkinter

import tkinter as tk
from tkinter import scrolledtext, messagebox, ttk
from emailguard_detector import parse_email_from_string, analyze_message

def run_scan():
    """Runs when the Scan button is clicked."""
    raw_text = input_box.get("1.0", tk.END).strip()
    if not raw_text:
        messagebox.showwarning("Empty Input", "Please paste an email message first.")
        return

    # analyze the pasted email
    msg = parse_email_from_string(raw_text)
    score, verdict, reasons, features = analyze_message(msg, enable_network_checks=False)

    # choose text color based on result
    if "High risk" in verdict: verdict_color = "#d9534f"
    elif "Suspicious" in verdict: verdict_color = "#f0ad4e"
    else: verdict_color = "#5cb85c"

    # clear old results
    result_box.config(state="normal")
    result_box.delete("1.0", tk.END)

    # show results
    result_box.insert(tk.END, f"Verdict: {verdict}\n", ("verdict",))
    result_box.insert(tk.END, f"Score: {score:.1f}\n\n")

    if reasons:
        result_box.insert(tk.END, "Reasons:\n", ("header",))
        for r in reasons:
            result_box.insert(tk.END, f" - {r}\n")
    else:
        result_box.insert(tk.END, "No major issues found.\n")

    # list blocked URLs
    blocked = features.get("blocked_urls", [])
    if blocked:
        result_box.insert(tk.END, "\nBlocked URLs:\n", ("header",))
        for u in blocked:
            result_box.insert(tk.END, f" - {u}\n")

    # short preview of email text
    result_box.insert(tk.END, "\nSnippet:\n", ("header",))
    result_box.insert(tk.END, features.get("body_snippet", "")[:500] + "\n")

    # style formatting
    result_box.tag_config("verdict", foreground=verdict_color, font=("Segoe UI", 11, "bold"))
    result_box.tag_config("header", font=("Segoe UI", 10, "bold"))
    result_box.config(state="disabled")

# --- GUI setup ---

window = tk.Tk()
window.title("EmailGuard — Phishing Detector")
window.geometry("900x650")
window.configure(bg="#121212")

style = ttk.Style(window)
style.theme_use("clam")

# Title label
tk.Label(window, text="EmailGuard — Phishing Email Detector",
         font=("Segoe UI", 14, "bold"), fg="white", bg="#121212").pack(pady=(15, 10))

# Input area
tk.Label(window, text="Paste Email Text Below:",
         font=("Segoe UI", 10, "bold"), fg="white", bg="#121212").pack(anchor="w", padx=12)
input_box = scrolledtext.ScrolledText(window, wrap=tk.WORD, height=15,
                                      font=("Consolas", 10), bg="#1e1e1e", fg="white",
                                      insertbackground="white")
input_box.pack(fill=tk.BOTH, expand=True, padx=12, pady=(0, 10))

# Button to run scan
scan_button = tk.Button(window, text="Scan Email", command=run_scan,
                        bg="#0078D7", fg="white", font=("Segoe UI", 10, "bold"),
                        relief="flat", padx=10, pady=6)
scan_button.pack(pady=(5, 15))

# Output box
tk.Label(window, text="Scan Results:",
         font=("Segoe UI", 10, "bold"), fg="white", bg="#121212").pack(anchor="w", padx=12)
result_box = scrolledtext.ScrolledText(window, wrap=tk.WORD, height=14,
                                       font=("Consolas", 10), bg="#1e1e1e", fg="white",
                                       insertbackground="white", state="disabled")
result_box.pack(fill=tk.BOTH, expand=True, padx=12, pady=(0, 12))

window.mainloop()
