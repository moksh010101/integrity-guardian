import os
import json
import hashlib
import csv
import tkinter as tk

from tkinter import filedialog, messagebox, ttk
from datetime import datetime


# PROJECT CONFIGURATION

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

BASELINE_FILE = os.path.join(BASE_DIR, "baseline.json")

REPORT_DIR = os.path.join(BASE_DIR, "reports")

os.makedirs(REPORT_DIR, exist_ok=True)


# SHA-256 HASH GENERATION

def calculate_hash(file_path):

    sha256 = hashlib.sha256()

    try:
        with open(file_path, "rb") as file:

            for chunk in iter(lambda: file.read(4096), b""):

                sha256.update(chunk)

        return sha256.hexdigest()

    except OSError:
        return None


# SCAN SELECTED FOLDER

def scan_folder(folder):

    files_data = {}

    for root, dirs, files in os.walk(folder, followlinks=False):

        dirs[:] = [
            d for d in dirs
            if not os.path.islink(os.path.join(root, d))
        ]

        for filename in files:

            path = os.path.join(root, filename)

            if os.path.islink(path):
                continue

            relative_path = os.path.relpath(path, folder)

            file_hash = calculate_hash(path)

            if file_hash is not None:

                files_data[relative_path] = {
                    "hash": file_hash,
                    "size": os.path.getsize(path)
                }

    return files_data


# MAIN APPLICATION

class IntegrityGuardian:

    def __init__(self, root):

        self.root = root

        self.root.title("Integrity Guardian - File Security System")

        self.root.geometry("850x600")

        self.root.configure(bg="#101827")

        self.folder = None

        self.results = []

        self.create_interface()


    # CREATE GUI

    def create_interface(self):

        title = tk.Label(
            self.root,
            text="INTEGRITY GUARDIAN",
            font=("Arial", 25, "bold"),
            bg="#101827",
            fg="#00e5ff"
        )

        title.pack(pady=20)

        subtitle = tk.Label(
            self.root,
            text="Smart File Integrity Monitoring System",
            font=("Arial", 12),
            bg="#101827",
            fg="white"
        )

        subtitle.pack(pady=5)

        self.status = tk.Label(
            self.root,
            text="Status: Select a folder to begin",
            font=("Arial", 11),
            bg="#101827",
            fg="#00ff99"
        )

        self.status.pack(pady=15)

        buttons = [
            ("Select Folder", self.select_folder),
            ("Create Baseline", self.create_baseline),
            ("Verify Integrity", self.verify_integrity),
            ("Export Security Report", self.export_report)
        ]

        for text, command in buttons:

            btn = tk.Button(
                self.root,
                text=text,
                command=command,
                font=("Arial", 12, "bold"),
                bg="#087f8c",
                fg="white",
                width=25,
                pady=8
            )

            btn.pack(pady=6)

        columns = ("file", "status")

        self.table = ttk.Treeview(
            self.root,
            columns=columns,
            show="headings",
            height=12
        )

        self.table.heading("file", text="File Name")

        self.table.heading("status", text="Security Status")

        self.table.column("file", width=550)

        self.table.column("status", width=200)

        self.table.pack(fill="both", expand=True, padx=20, pady=20)


    # SELECT FOLDER

    def select_folder(self):

        folder = filedialog.askdirectory()

        if folder:

            self.folder = folder

            self.status.config(text="Selected: " + folder)


    # CREATE BASELINE

    def create_baseline(self):

        if not self.folder:

            messagebox.showwarning(
                "Warning",
                "Please select a folder first."
            )

            return

        data = scan_folder(self.folder)

        baseline = {
            "folder": self.folder,
            "created": datetime.now().isoformat(),
            "files": data
        }

        with open(BASELINE_FILE, "w", encoding="utf-8") as file:

            json.dump(baseline, file, indent=4)

        messagebox.showinfo(
            "Success",
            f"Baseline created for {len(data)} files."
        )

        self.status.config(text="Status: Baseline Created Successfully")


    # VERIFY FILE INTEGRITY

    def verify_integrity(self):

        if not self.folder:

            messagebox.showwarning(
                "Warning",
                "Select a folder first."
            )

            return

        if not os.path.exists(BASELINE_FILE):

            messagebox.showerror(
                "Error",
                "Create a baseline first."
            )

            return

        with open(BASELINE_FILE, "r", encoding="utf-8") as file:

            baseline = json.load(file)

        if os.path.realpath(self.folder) != os.path.realpath(baseline["folder"]):

            messagebox.showerror(
                "Error",
                "Selected folder does not match the baseline."
            )

            return

        old_files = baseline["files"]

        new_files = scan_folder(self.folder)

        self.results = []

        for filename in sorted(set(old_files) | set(new_files)):

            if filename not in old_files:

                status = "NEW FILE"

            elif filename not in new_files:

                status = "DELETED"

            elif old_files[filename]["hash"] != new_files[filename]["hash"]:

                status = "MODIFIED"

            else:

                status = "UNCHANGED"

            self.results.append({
                "file": filename,
                "status": status,
                "old_hash": old_files.get(filename, {}).get("hash", ""),
                "new_hash": new_files.get(filename, {}).get("hash", "")
            })

        for item in self.table.get_children():

            self.table.delete(item)

        for result in self.results:

            self.table.insert(
                "",
                "end",
                values=(result["file"], result["status"])
            )

        changed = sum(
            1 for r in self.results
            if r["status"] != "UNCHANGED"
        )

        self.status.config(
            text=f"Verification Complete | Changes Found: {changed}"
        )

        messagebox.showinfo(
            "Verification Complete",
            f"Files checked: {len(self.results)}\nChanges detected: {changed}"
        )


    # EXPORT CSV REPORT

    def export_report(self):

        if not self.results:

            messagebox.showwarning(
                "Warning",
                "Perform verification first."
            )

            return

        filename = "Security_Report_" + datetime.now().strftime(
            "%Y%m%d_%H%M%S"
        ) + ".csv"

        report_path = os.path.join(REPORT_DIR, filename)

        with open(report_path, "w", newline="", encoding="utf-8") as file:

            writer = csv.DictWriter(
                file,
                fieldnames=["file", "status", "old_hash", "new_hash"]
            )

            writer.writeheader()

            writer.writerows(self.results)

        messagebox.showinfo(
            "Report Generated",
            f"Security report saved at:\n{report_path}"
        )


# RUN APPLICATION

if __name__ == "__main__":

    root = tk.Tk()

    app = IntegrityGuardian(root)

    root.mainloop()