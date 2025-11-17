#!/usr/bin/env python3
"""
Command-line interface for Digital Forensics Suite.
"""

import click
import sys
from pathlib import Path

from .imaging.disk_imager import DiskImager
from .filesystem.analyzer import FileSystemAnalyzer
from .memory.analyzer import MemoryAnalyzer
from .timeline.builder import TimelineBuilder
from .reports.generator import ReportGenerator


@click.group()
@click.version_option(version='1.0.0')
def main():
    """Digital Forensics Suite - Professional forensic investigation toolkit."""
    pass


@main.command()
@click.option('--source', '-s', required=True, help='Source device or file')
@click.option('--output', '-o', required=True, help='Output image path')
@click.option('--format', '-f', default='raw', help='Image format (raw, e01, aff)')
@click.option('--verify/--no-verify', default=True, help='Verify image integrity')
@click.option('--case-id', help='Case identifier')
def image(source, output, format, verify, case_id):
    """Create forensic disk image."""
    click.echo(f"Creating forensic image from {source}...")

    imager = DiskImager(case_id=case_id)

    def progress_callback(bytes_processed, total_bytes):
        if total_bytes > 0:
            percent = (bytes_processed / total_bytes) * 100
            click.echo(f"\rProgress: {percent:.2f}% ({bytes_processed:,} / {total_bytes:,} bytes)", nl=False)

    try:
        metadata = imager.create_image(
            source=source,
            output=output,
            format=format,
            verify=verify,
            progress_callback=progress_callback
        )

        click.echo("\n\nImage created successfully!")
        click.echo(f"  MD5: {metadata['hashes']['md5']}")
        click.echo(f"  SHA-256: {metadata['hashes']['sha256']}")
        click.echo(f"  Size: {metadata['size']:,} bytes")

    except Exception as e:
        click.echo(f"\nError: {e}", err=True)
        sys.exit(1)


@main.command()
@click.option('--image', '-i', required=True, help='Disk image path')
@click.option('--output', '-o', help='Output directory for results')
def analyze(image, output):
    """Analyze disk image."""
    click.echo(f"Analyzing image: {image}")

    try:
        analyzer = FileSystemAnalyzer(image)
        info = analyzer.get_filesystem_info()

        click.echo(f"\nFilesystem Type: {info['type']}")
        click.echo(f"Image Path: {info['image_path']}")

        # List deleted files
        deleted = analyzer.recover_deleted_files()
        click.echo(f"\nDeleted Files Found: {len(deleted)}")

        if deleted and output:
            import json
            output_path = Path(output) / 'deleted_files.json'
            output_path.parent.mkdir(parents=True, exist_ok=True)

            with open(output_path, 'w') as f:
                json.dump(deleted, f, indent=2)

            click.echo(f"Results saved to: {output_path}")

    except Exception as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)


@main.command()
@click.option('--memory', '-m', required=True, help='Memory dump path')
@click.option('--output', '-o', help='Output directory for results')
@click.option('--yara-rules', help='Path to YARA rules')
def memory(memory, output, yara_rules):
    """Analyze memory dump."""
    click.echo(f"Analyzing memory dump: {memory}")

    try:
        analyzer = MemoryAnalyzer(memory)

        click.echo("\nExtracting processes...")
        processes = analyzer.extract_processes()
        click.echo(f"Found {len(processes)} processes")

        click.echo("\nExtracting network connections...")
        connections = analyzer.extract_network_connections()
        click.echo(f"Found {len(connections)} connections")

        # YARA scan if rules provided
        if yara_rules:
            click.echo(f"\nScanning with YARA rules: {yara_rules}")
            matches = analyzer.yara_scan(yara_rules)
            click.echo(f"Found {len(matches)} YARA matches")

        if output:
            import json
            output_dir = Path(output)
            output_dir.mkdir(parents=True, exist_ok=True)

            with open(output_dir / 'processes.json', 'w') as f:
                json.dump(processes, f, indent=2)

            with open(output_dir / 'connections.json', 'w') as f:
                json.dump(connections, f, indent=2)

            click.echo(f"\nResults saved to: {output_dir}")

    except Exception as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)


@main.command()
@click.option('--output', '-o', required=True, help='Output timeline file')
@click.option('--format', '-f', default='html', help='Output format (html, json, csv)')
@click.option('--fs-image', help='Filesystem image path')
@click.option('--registry', help='Registry hive path')
@click.option('--browser', help='Browser history database path')
def timeline(output, format, fs_image, registry, browser):
    """Build forensic timeline."""
    click.echo("Building forensic timeline...")

    builder = TimelineBuilder()

    if fs_image:
        click.echo(f"Adding filesystem events from: {fs_image}")
        builder.add_filesystem_events(fs_image)

    if registry:
        click.echo(f"Adding registry events from: {registry}")
        builder.add_registry_events(registry)

    if browser:
        click.echo(f"Adding browser history from: {browser}")
        builder.add_browser_history(browser)

    timeline_events = builder.build()
    click.echo(f"\nTotal events: {len(timeline_events)}")

    # Export timeline
    if format == 'html':
        builder.export_html(output)
    elif format == 'json':
        builder.export_json(output)
    elif format == 'csv':
        builder.export_csv(output)

    click.echo(f"Timeline saved to: {output}")


@main.command()
@click.option('--case-id', required=True, help='Case identifier')
@click.option('--output', '-o', required=True, help='Output report path')
@click.option('--template', default='law_enforcement', help='Report template')
@click.option('--format', '-f', default='html', help='Output format (html, pdf)')
def report(case_id, output, template, format):
    """Generate forensic report."""
    click.echo(f"Generating report for case: {case_id}")

    generator = ReportGenerator(case_id=case_id)

    generator.set_executive_summary(
        "This is an automated forensic investigation report generated by the Digital Forensics Suite."
    )

    generator.set_conclusions(
        "Investigation is ongoing. Further analysis required."
    )

    try:
        generator.generate(output, template=template, format=format)
        click.echo(f"Report generated: {output}")

    except Exception as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)


@main.command()
@click.option('--host', default='0.0.0.0', help='Host to bind to')
@click.option('--port', default=5000, help='Port to bind to')
def web(host, port):
    """Start web interface."""
    click.echo(f"Starting web interface on {host}:{port}")
    click.echo("Access at: http://localhost:5000")
    click.echo("Default credentials: admin / forensics123")

    from .web.app import create_app
    app = create_app()
    app.run(host=host, port=port, debug=False)


if __name__ == '__main__':
    main()
