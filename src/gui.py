"""Tkinter GUI for the OSINT Domain Intelligence Dashboard."""
import json
import os
import time
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor, as_completed
from tkinter import filedialog, messagebox, ttk
from typing import Any, Dict, List, Optional

import matplotlib

matplotlib.use("TkAgg")
from matplotlib.figure import Figure
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg

from .analysis import (
    compute_threat_score,
    record_type_counts,
    summarize_certs,
    summarize_dns,
)
from .collectors import (
    Collector,
    CrtShCollector,
    DnsCollector,
    IpGeoCollector,
    RdapCollector,
)
from .exporter import export_csv, export_json
from .utils import classify_target, is_valid_target, now_iso

WINDOW_TITLE = "OSINT Domain Intelligence Dashboard"
WINDOW_SIZE = "1100x750"
SAMPLE_OUTPUT_DIR = "sample_output"


class DashboardApp:
    """Main application class. Owns the Tk root and all widgets."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title(WINDOW_TITLE)
        self.root.geometry(WINDOW_SIZE)
        self.root.minsize(900, 600)

        self.collectors: List[Collector] = [
            RdapCollector(),
            DnsCollector(),
            IpGeoCollector(),
            CrtShCollector(),
        ]
        self.results: Dict[str, Any] = {}
        self.timings: Dict[str, float] = {}

        self._build_input_bar()
        self._build_notebook()
        self._build_status_bar()

    def _build_input_bar(self) -> None:
        """Build the top input row with target field and action buttons."""
        bar = ttk.Frame(self.root, padding=(10, 8))
        bar.pack(side=tk.TOP, fill=tk.X)

        ttk.Label(bar, text="Target (domain or IP):").pack(side=tk.LEFT)
        self.target_var = tk.StringVar()
        entry = ttk.Entry(bar, textvariable=self.target_var, width=50)
        entry.pack(side=tk.LEFT, padx=(8, 8))
        entry.bind("<Return>", lambda _e: self._on_investigate())

        ttk.Button(bar, text="Investigate", command=self._on_investigate).pack(side=tk.LEFT, padx=2)
        ttk.Button(bar, text="Clear", command=self._on_clear).pack(side=tk.LEFT, padx=2)
        ttk.Button(bar, text="Export JSON", command=self._on_export_json).pack(side=tk.LEFT, padx=2)
        ttk.Button(bar, text="Export CSV", command=self._on_export_csv).pack(side=tk.LEFT, padx=2)

    def _build_notebook(self) -> None:
        """Build the tabbed main area."""
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 6))

        self.summary_tab = ttk.Frame(self.notebook)
        self.rdap_tab = ttk.Frame(self.notebook)
        self.dns_tab = ttk.Frame(self.notebook)
        self.geo_tab = ttk.Frame(self.notebook)
        self.cert_tab = ttk.Frame(self.notebook)
        self.analysis_tab = ttk.Frame(self.notebook)
        self.raw_tab = ttk.Frame(self.notebook)

        self.notebook.add(self.summary_tab, text="Summary")
        self.notebook.add(self.rdap_tab, text="RDAP")
        self.notebook.add(self.dns_tab, text="DNS")
        self.notebook.add(self.geo_tab, text="Geolocation")
        self.notebook.add(self.cert_tab, text="Certificates")
        self.notebook.add(self.analysis_tab, text="Analysis")
        self.notebook.add(self.raw_tab, text="Raw JSON")

        self.summary_text = self._make_scrolled_text(self.summary_tab)
        self.rdap_text = self._make_scrolled_text(self.rdap_tab)
        self.dns_text = self._make_scrolled_text(self.dns_tab)
        self.geo_panel = ttk.Frame(self.geo_tab)
        self.geo_panel.pack(fill=tk.BOTH, expand=True)
        self.cert_text = self._make_scrolled_text(self.cert_tab)
        self.analysis_panel = ttk.Frame(self.analysis_tab)
        self.analysis_panel.pack(fill=tk.BOTH, expand=True)
        self.raw_text = self._make_scrolled_text(self.raw_tab)

    def _build_status_bar(self) -> None:
        """Build the bottom status bar."""
        self.status_var = tk.StringVar(value="Ready.")
        bar = ttk.Frame(self.root, padding=(10, 4), relief=tk.SUNKEN)
        bar.pack(side=tk.BOTTOM, fill=tk.X)
        ttk.Label(bar, textvariable=self.status_var).pack(side=tk.LEFT)

    @staticmethod
    def _make_scrolled_text(parent: ttk.Frame) -> tk.Text:
        """Create a Text widget with a vertical scrollbar inside parent."""
        frame = ttk.Frame(parent)
        frame.pack(fill=tk.BOTH, expand=True)
        text = tk.Text(frame, wrap=tk.WORD, font=("Consolas", 10))
        scroll = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=text.yview)
        text.configure(yscrollcommand=scroll.set, state=tk.DISABLED)
        text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)
        return text

    @staticmethod
    def _set_text(widget: tk.Text, content: str) -> None:
        """Replace the contents of a Text widget."""
        widget.configure(state=tk.NORMAL)
        widget.delete("1.0", tk.END)
        widget.insert(tk.END, content)
        widget.configure(state=tk.DISABLED)

    @staticmethod
    def _clear_panel(panel: ttk.Frame) -> None:
        """Remove all child widgets from a panel."""
        for child in panel.winfo_children():
            child.destroy()

    def _on_investigate(self) -> None:
        """Run all collectors against the current target value."""
        target = self.target_var.get().strip()
        if not is_valid_target(target):
            messagebox.showerror(
                "Invalid input",
                "Please enter a valid domain name or IP address.",
            )
            return

        self.status_var.set(f"Querying {len(self.collectors)} sources for {target} ...")
        self.root.update_idletasks()
        self._set_text(self.summary_text, "Investigation in progress ...")

        self.root.after(50, lambda: self._run_collectors(target))

    def _run_collectors(self, target: str) -> None:
        """Execute all collectors in parallel and update tabs when done."""
        results: Dict[str, Any] = {}
        timings: Dict[str, float] = {}
        successes = 0
        start_time = time.monotonic()

        with ThreadPoolExecutor(max_workers=len(self.collectors)) as pool:
            future_to_collector = {
                pool.submit(self._timed_collect, collector, target): collector
                for collector in self.collectors
            }
            for future in as_completed(future_to_collector):
                collector = future_to_collector[future]
                payload, elapsed = future.result()
                results[collector.name] = payload
                timings[collector.name] = elapsed
                if not payload.get("error"):
                    successes += 1
                self.status_var.set(f"Completed {collector.name} in {elapsed:.2f}s ...")
                self.root.update_idletasks()

        elapsed_total = time.monotonic() - start_time
        results["_target"] = target
        results["_target_kind"] = classify_target(target)
        results["_timestamp"] = now_iso()

        self.results = results
        self.timings = timings
        self._render_all(results, timings)
        self.status_var.set(
            f"Done. {successes} of {len(self.collectors)} sources succeeded in {elapsed_total:.1f}s."
        )

    @staticmethod
    def _timed_collect(collector: Collector, target: str) -> tuple:
        """Run a single collector and return (payload, elapsed_seconds)."""
        start = time.monotonic()
        try:
            payload = collector.collect(target)
        except Exception as exc:
            payload = {"source": collector.name, "error": f"Unexpected error: {exc}"}
        elapsed = time.monotonic() - start
        return payload, elapsed

    def _render_all(self, results: Dict[str, Any], timings: Dict[str, float]) -> None:
        """Populate every tab with the latest results."""
        self._render_summary(results, timings)
        self._render_rdap(results.get("RDAP", {}))
        self._render_dns(results.get("DNS", {}))
        self._render_geo(results.get("IPGeolocation", {}))
        self._render_cert(results.get("CertificateTransparency", {}))
        self._render_analysis(results, timings)
        self._render_raw(results)

    def _render_summary(self, results: Dict[str, Any], timings: Dict[str, float]) -> None:
        """Populate the Summary tab."""
        target = results.get("_target", "")
        kind = results.get("_target_kind", "")
        timestamp = results.get("_timestamp", "")
        scoring = compute_threat_score(results)

        lines: List[str] = []
        lines.append(f"Target:            {target}")
        lines.append(f"Target type:       {kind}")
        lines.append(f"Timestamp:         {timestamp}")
        lines.append(f"Threat indicator:  {scoring['category']} ({scoring['score']}/100)")
        if scoring.get("age_days") is not None:
            lines.append(f"Domain age:        {scoring['age_days']} days")
        if scoring.get("days_to_expiry") is not None:
            lines.append(f"Days to expiry:    {scoring['days_to_expiry']}")
        lines.append("")
        lines.append("Per source:")

        for collector in self.collectors:
            data = results.get(collector.name, {})
            elapsed = timings.get(collector.name, 0.0)
            if data.get("error"):
                lines.append(f"  {collector.name:<24} FAILED   [{elapsed:.2f}s]   {data['error']}")
            elif data.get("not_applicable"):
                lines.append(f"  {collector.name:<24} N/A      [{elapsed:.2f}s]   {data.get('message', '')}")
            else:
                lines.append(f"  {collector.name:<24} OK       [{elapsed:.2f}s]   {self._summary_one_liner(collector.name, data)}")

        self._set_text(self.summary_text, "\n".join(lines))

    @staticmethod
    def _summary_one_liner(source: str, data: Dict[str, Any]) -> str:
        """Build a one-line summary for the Summary tab."""
        if source == "RDAP":
            return f"registrar={data.get('registrar') or 'unknown'}, created={data.get('created') or 'unknown'}"
        if source == "DNS":
            counts = record_type_counts(data)
            return f"A={counts['A']} MX={counts['MX']} NS={counts['NS']} SPF={data.get('has_spf')} DMARC={data.get('has_dmarc')}"
        if source == "IPGeolocation":
            return f"{data.get('city') or 'unknown'}, {data.get('country') or 'unknown'} ({data.get('isp') or 'unknown ISP'})"
        if source == "CertificateTransparency":
            return f"{data.get('total_certificates', 0)} certificates, {len(data.get('unique_subdomains', []))} subdomains"
        return ""

    def _render_rdap(self, data: Dict[str, Any]) -> None:
        """Populate the RDAP tab."""
        if not data:
            self._set_text(self.rdap_text, "(No RDAP data)")
            return
        if data.get("error"):
            self._set_text(self.rdap_text, f"RDAP lookup failed: {data['error']}")
            return
        lines = [
            f"Registrar:        {data.get('registrar') or 'Unknown'}",
            f"Created:          {data.get('created') or 'Unknown'}",
            f"Expires:          {data.get('expires') or 'Unknown'}",
            f"Last updated:     {data.get('updated') or 'Unknown'}",
            f"Country:          {data.get('country') or 'Unknown'}",
            f"Abuse contact:    {data.get('abuse_email') or 'Not listed'}",
            "",
            "Status flags:",
        ]
        for flag in data.get("status", []) or ["(none)"]:
            lines.append(f"  - {flag}")
        lines.append("")
        lines.append("Name servers:")
        for ns in data.get("nameservers", []) or ["(none)"]:
            lines.append(f"  - {ns}")
        self._set_text(self.rdap_text, "\n".join(lines))

    def _render_dns(self, data: Dict[str, Any]) -> None:
        """Populate the DNS tab."""
        if not data:
            self._set_text(self.dns_text, "(No DNS data)")
            return
        if data.get("error"):
            self._set_text(self.dns_text, f"DNS lookup failed: {data['error']}")
            return

        spf_mark = "[OK]" if data.get("has_spf") else "[MISSING]"
        dmarc_mark = "[OK]" if data.get("has_dmarc") else "[MISSING]"

        lines: List[str] = []
        lines.append(f"SPF record:    {spf_mark}")
        lines.append(f"DMARC record:  {dmarc_mark}")
        lines.append("")
        lines.append("A records:")
        for r in data.get("a_records", []) or ["(none)"]:
            lines.append(f"  - {r}")
        lines.append("")
        lines.append("AAAA records:")
        for r in data.get("aaaa_records", []) or ["(none)"]:
            lines.append(f"  - {r}")
        lines.append("")
        lines.append("MX records:")
        for mx in data.get("mx_records", []) or []:
            lines.append(f"  - priority={mx['priority']}  host={mx['host']}")
        if not data.get("mx_records"):
            lines.append("  (none)")
        lines.append("")
        lines.append("NS records:")
        for r in data.get("ns_records", []) or ["(none)"]:
            lines.append(f"  - {r}")
        lines.append("")
        lines.append("TXT records:")
        for r in data.get("txt_records", []) or ["(none)"]:
            lines.append(f"  - {r}")
        lines.append("")
        soa = data.get("soa_record")
        lines.append("SOA record:")
        if soa:
            for k, v in soa.items():
                lines.append(f"  {k}: {v}")
        else:
            lines.append("  (none)")

        self._set_text(self.dns_text, "\n".join(lines))

    def _render_geo(self, data: Dict[str, Any]) -> None:
        """Populate the Geolocation tab with facts and a world map."""
        self._clear_panel(self.geo_panel)
        info = ttk.Frame(self.geo_panel, padding=10)
        info.pack(side=tk.TOP, fill=tk.X)

        if not data or data.get("error"):
            ttk.Label(
                info,
                text=f"Geolocation lookup failed: {data.get('error', 'no data')}" if data else "No data",
                foreground="red",
            ).pack(anchor=tk.W)
            return

        rows = [
            ("IP", data.get("ip")),
            ("Country", f"{data.get('country')} ({data.get('country_code')})"),
            ("Region", data.get("region")),
            ("City", data.get("city")),
            ("Postal code", data.get("zip_code")),
            ("Latitude", data.get("latitude")),
            ("Longitude", data.get("longitude")),
            ("Timezone", data.get("timezone")),
            ("ISP", data.get("isp")),
            ("Organization", data.get("organization")),
            ("ASN", data.get("asn")),
        ]
        for i, (label, value) in enumerate(rows):
            ttk.Label(info, text=f"{label}:", width=15, anchor=tk.W).grid(row=i, column=0, sticky=tk.W)
            ttk.Label(info, text=str(value if value is not None else "")).grid(row=i, column=1, sticky=tk.W)

        lat = data.get("latitude")
        lon = data.get("longitude")
        if lat is None or lon is None:
            return

        fig = Figure(figsize=(7, 3.2), dpi=100)
        ax = fig.add_subplot(111)
        self._draw_world_outline(ax)
        ax.scatter([lon], [lat], s=120, color="#d62728", edgecolors="black", zorder=5)
        ax.annotate(
            data.get("city") or data.get("country") or "target",
            xy=(lon, lat),
            xytext=(8, 8),
            textcoords="offset points",
            fontsize=9,
        )
        ax.set_xlim(-180, 180)
        ax.set_ylim(-90, 90)
        ax.set_xticks([-180, -120, -60, 0, 60, 120, 180])
        ax.set_yticks([-90, -45, 0, 45, 90])
        ax.set_xlabel("Longitude")
        ax.set_ylabel("Latitude")
        ax.set_title("Approximate hosting location")
        ax.grid(True, linestyle=":", alpha=0.3)
        canvas = FigureCanvasTkAgg(fig, master=self.geo_panel)
        canvas.draw()
        canvas.get_tk_widget().pack(side=tk.BOTTOM, fill=tk.BOTH, expand=True, padx=10, pady=10)

    @staticmethod
    def _draw_world_outline(ax) -> None:
        """Draw a very simplified world reference using a few rectangles per continent.

        This is not cartographically accurate. It is a portable visual cue so that the
        plotted point has a recognizable spatial context without requiring cartopy or
        any external coastline data file.
        """
        boxes = [
            (-170, -10, 50, 80, "North America"),
            (-90, -60, 30, 50, "South America"),
            (-25, 30, 65, 40, "Europe"),
            (-20, -40, 80, 75, "Africa"),
            (40, 0, 130, 75, "Asia"),
            (110, -45, 50, 25, "Oceania"),
            (-180, -90, 360, 20, "Antarctica"),
        ]
        for x, y, w, h, _name in boxes:
            ax.add_patch(
                matplotlib.patches.Rectangle(
                    (x, y), w, h, linewidth=0.8, edgecolor="#888888", facecolor="#eaeaea"
                )
            )

    def _render_cert(self, data: Dict[str, Any]) -> None:
        """Populate the Certificates tab."""
        if not data:
            self._set_text(self.cert_text, "(No certificate data)")
            return
        if data.get("not_applicable"):
            self._set_text(self.cert_text, data.get("message", "Not applicable for IP addresses"))
            return
        if data.get("error"):
            self._set_text(self.cert_text, f"CT lookup failed: {data['error']}")
            return
        lines = [
            f"Total certificates:   {data.get('total_certificates', 0)}",
            f"Earliest cert date:   {data.get('earliest_cert_date') or 'unknown'}",
            f"Latest cert date:     {data.get('latest_cert_date') or 'unknown'}",
            "",
            f"Issuers ({len(data.get('issuers', []))}):",
        ]
        for issuer in data.get("issuers", []) or ["(none)"]:
            lines.append(f"  - {issuer}")
        lines.append("")
        subdomains = data.get("unique_subdomains", []) or []
        lines.append(f"Unique subdomains ({len(subdomains)}):")
        for sub in subdomains:
            lines.append(f"  - {sub}")
        if not subdomains:
            lines.append("  (none)")
        self._set_text(self.cert_text, "\n".join(lines))

    def _render_analysis(self, results: Dict[str, Any], timings: Dict[str, float]) -> None:
        """Populate the Analysis tab with score breakdown and three charts."""
        self._clear_panel(self.analysis_panel)
        scoring = compute_threat_score(results)

        header = ttk.Frame(self.analysis_panel, padding=10)
        header.pack(side=tk.TOP, fill=tk.X)
        ttk.Label(
            header,
            text=f"Threat Indicator: {scoring['category']} ({scoring['score']} / 100)",
            font=("Segoe UI", 14, "bold"),
        ).pack(anchor=tk.W)
        ttk.Label(header, text=scoring["summary"], wraplength=900).pack(anchor=tk.W, pady=(4, 4))

        breakdown = ttk.LabelFrame(self.analysis_panel, text="Factor breakdown", padding=8)
        breakdown.pack(side=tk.TOP, fill=tk.X, padx=10, pady=4)
        for f in scoring["factors"]:
            mark = "[X]" if f["triggered"] else "[ ]"
            ttk.Label(
                breakdown,
                text=f"{mark}  +{f['weight']:>2}  {f['factor']}",
                font=("Consolas", 10),
            ).pack(anchor=tk.W)

        charts_frame = ttk.Frame(self.analysis_panel)
        charts_frame.pack(side=tk.TOP, fill=tk.BOTH, expand=True, padx=10, pady=8)

        fig = Figure(figsize=(10, 4.2), dpi=100)
        ax1 = fig.add_subplot(1, 3, 1)
        ax2 = fig.add_subplot(1, 3, 2)
        ax3 = fig.add_subplot(1, 3, 3)

        counts = record_type_counts(results.get("DNS", {}))
        ax1.bar(list(counts.keys()), list(counts.values()), color="#4c78a8")
        ax1.set_title("DNS record counts")
        ax1.set_ylabel("Records")
        for label in ax1.get_xticklabels():
            label.set_rotation(0)

        cert_data = results.get("CertificateTransparency", {})
        issuers = cert_data.get("issuers", []) if isinstance(cert_data, dict) else []
        if issuers:
            sizes = [1] * len(issuers)
            ax2.pie(sizes, labels=issuers[:8], autopct="%1.0f%%", textprops={"fontsize": 8})
            ax2.set_title("Certificate issuers")
        else:
            ax2.text(0.5, 0.5, "No issuer data", ha="center", va="center", transform=ax2.transAxes)
            ax2.set_title("Certificate issuers")
            ax2.axis("off")

        names = list(timings.keys())
        values = [timings.get(n, 0.0) for n in names]
        ax3.bar(names, values, color="#54a24b")
        ax3.set_title("Source response time (s)")
        ax3.set_ylabel("Seconds")
        for label in ax3.get_xticklabels():
            label.set_rotation(20)
            label.set_horizontalalignment("right")

        fig.tight_layout()
        canvas = FigureCanvasTkAgg(fig, master=charts_frame)
        canvas.draw()
        canvas.get_tk_widget().pack(fill=tk.BOTH, expand=True)

    def _render_raw(self, results: Dict[str, Any]) -> None:
        """Populate the Raw JSON tab."""
        try:
            payload = json.dumps(results, indent=2, sort_keys=True, default=str)
        except (TypeError, ValueError) as exc:
            payload = f"Could not serialize results: {exc}"
        self._set_text(self.raw_text, payload)

    def _on_clear(self) -> None:
        """Reset target field and all tabs."""
        self.target_var.set("")
        self.results = {}
        self.timings = {}
        for widget in (self.summary_text, self.rdap_text, self.dns_text, self.cert_text, self.raw_text):
            self._set_text(widget, "")
        self._clear_panel(self.geo_panel)
        self._clear_panel(self.analysis_panel)
        self.status_var.set("Cleared.")

    def _on_export_json(self) -> None:
        """Export current results to a JSON file selected by the user."""
        if not self.results:
            messagebox.showinfo("Nothing to export", "Run an investigation first.")
            return
        default = self._default_export_path("json")
        path = filedialog.asksaveasfilename(
            title="Export JSON",
            defaultextension=".json",
            initialfile=os.path.basename(default),
            initialdir=os.path.dirname(default) or os.getcwd(),
            filetypes=[("JSON", "*.json")],
        )
        if not path:
            return
        export_json(self.results, path)
        self.status_var.set(f"Exported JSON to {path}")

    def _on_export_csv(self) -> None:
        """Export current results to a CSV file selected by the user."""
        if not self.results:
            messagebox.showinfo("Nothing to export", "Run an investigation first.")
            return
        default = self._default_export_path("csv")
        path = filedialog.asksaveasfilename(
            title="Export CSV",
            defaultextension=".csv",
            initialfile=os.path.basename(default),
            initialdir=os.path.dirname(default) or os.getcwd(),
            filetypes=[("CSV", "*.csv")],
        )
        if not path:
            return
        export_csv(self.results, path)
        self.status_var.set(f"Exported CSV to {path}")

    def _default_export_path(self, extension: str) -> str:
        """Build a default export path inside sample_output/."""
        target = self.results.get("_target", "result")
        safe_target = target.replace("/", "_").replace("\\", "_")
        timestamp = time.strftime("%Y%m%d_%H%M%S")
        directory = os.path.join(os.getcwd(), SAMPLE_OUTPUT_DIR)
        try:
            os.makedirs(directory, exist_ok=True)
        except OSError:
            directory = os.getcwd()
        return os.path.join(directory, f"{safe_target}_{timestamp}.{extension}")


def launch_app() -> None:
    """Construct the Tk root and run the main loop."""
    import matplotlib.patches  # noqa: F401  (registers Rectangle for use in _draw_world_outline)
    root = tk.Tk()
    DashboardApp(root)
    root.mainloop()
