"""
DRAKVUF engines that DRAKVUF Sandbox works with: the minimum supported engine.
Only data: version_detection.py works on it.

DRAKVUF engines are pinned here with pairs of a main height and a commit
(MINIMUM_DRAKVUF_MAIN_HEIGHT/MINIMUM_DRAKVUF_COMMIT_HASH). The commit is the
full hash of a commit on the first-parent history of tklengyel/drakvuf main,
and the height is its main height (git rev-list --count <commit>).
"""

# The oldest supported DRAKVUF engine: the one pinned in the drakvuf submodule
MINIMUM_DRAKVUF_MAIN_HEIGHT = 1509
MINIMUM_DRAKVUF_COMMIT_HASH = "640e266d469add4ccf9fbfbd5176a3f169dd7d5e"
