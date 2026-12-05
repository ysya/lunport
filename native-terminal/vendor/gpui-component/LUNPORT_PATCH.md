# Lunport changes

This directory contains the published `gpui-component` 0.5.1 crate with its Apache license. `LUNPORT_PATCH.json` identifies the original archive and upstream revision. The application lockfile supplies the dependency versions.

The completion popup anchors to the caret's window coordinates, moves above the caret when that side has more usable space, and limits the list's height to the available space. GPUI fits the result within the viewport horizontally. The existing completion provider, item selection and input handling are reused.

A popup submenu can show a right-aligned hint before its chevron. Lunport uses the hint for the current terminal text size.

A dropdown can start open so the terminal options can be exercised directly in a preview.

Popup menus and select option lists use the same compact, low-opacity shadow.

Notifications use a compact stack that the application places in its lower-right corner. The existing notification entities still handle dismissal and expiry.
