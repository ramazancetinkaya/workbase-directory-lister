# workbase — Modern Directory Lister

A high-performance, single-file PHP directory lister and manager with a modern, responsive user interface. It transforms any folder on your server into a highly interactive, desktop-grade workspace instantly upon placement.

<div align="center">

| Screenshot |
| :---: |
| ![WorkBase Directory Lister Screenshot](./workbase-screenshot.png) |

</div>

---

## Key Features

- **Instant Deployment**: Pure zero-configuration. Drop `index.php` into any directory to instantly list and manage files.
- **Path Traversal Shield**: Rigid security sandboxing isolates all execution within the root directory and blocks parent traversal.
- **File & Folder Operations**: Create files/folders, rename, delete, and move. Supports drag-and-drop and clipboard cut/paste.
- **Dedicated Archive Sidebar**: Moves files to a hidden archive directory with automatic timestamp suffixes to prevent collisions. Includes one-click restoration.
- **Recursive Search with Debounce**: Fast deep scanning across directories. Categorizes results under Home or Archive, and includes a "Go to Parent" context action.
- **Safe View Action**: Allows clicking strictly for safe MIME types (PDF, txt, code, images, audio/video) in a new tab. All other extensions remain non-interactive.
- **Live Sync & Offline Guard**: Freezes the interface with a modal on network loss and recovers instantly when online. Displays synchronization timestamps.
- **Smart Background Auto-Sync**: Silently updates lists every 60 seconds without reloads, automatically pausing if active user activity is detected.
- **Adaptive UI**: Dynamically hides file permissions and modify dates on mobile screens to prevent horizontal layout breakages.

## Technical Requirements

- **PHP version**: 8.0.0 or higher
- A modern web browser (latest version)
- Fully compatible across Windows, macOS, and Linux filesystem

### Browser Compatibility
Tested and working on:
  - Chrome (latest)
  - Firefox (latest)
  - Safari (latest)
  - Edge (latest)
  - Mobile browsers (iOS Safari, Android Chrome) 

## Quick Start

1. Download or copy the `index.php` file.
2. Place the file inside the directory you wish to list or manage.
3. Access the directory path on your web server via browser (e.g., `http://localhost/my-folder/`).

## Licensing & Copyright Terms

This project is open-source and free to be integrated, customized, and utilized in any personal or commercial setup under the following strict condition:

> ⚠️ **Mandatory Condition:** You **MUST NOT** remove, hide, alter, or obscure the copyright footer link ("ramazancetinkaya" pointing to [github.com/ramazancetinkaya](https://github.com/ramazancetinkaya)) located in the bottom-right corner of the application interface.

## Support & Feedback

Whether you need to report an issue, propose a new feature, require setup and integration guidance, or submit a security disclosure, please reach out directly:

📧 **Contact Email**: `ramazancetinkayasolutions@protonmail.com`

---

> **Developer's Note:**  
> *"Since it is crafted by a cybersecurity expert and a web developer, you can use it with absolute confidence and peace of mind. However, please refrain from trying to break it. The developer is not responsible for any direct or indirect damages, data loss, or misuse of this application."*
