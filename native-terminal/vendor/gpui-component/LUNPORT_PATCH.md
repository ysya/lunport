# Completion popup placement

This directory contains the published `gpui-component` 0.5.1 crate with its Apache license. `LUNPORT_PATCH.json` identifies the original archive and upstream revision. The application lockfile supplies the dependency versions.

The completion popup anchors to the caret's window coordinates, moves above the caret when that side has more usable space, and limits the list's height to the available space. GPUI fits the result within the viewport horizontally. The existing completion provider, item selection and input handling are reused.
