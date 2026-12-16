"""
DRAKVUF engines that DRAKVUF Sandbox works with: the minimum supported engine
and the feature flags. Only data: version_detection.py and feature_flags.py
work on it.

DRAKVUF engines are pinned here with pairs of a main height and a commit
(MINIMUM_DRAKVUF_MAIN_HEIGHT/MINIMUM_DRAKVUF_COMMIT_HASH, min_height/min_commit
of standard feature flags). The commit is the full hash of a commit on the
first-parent history of tklengyel/drakvuf main, and the height is its main
height (git rev-list --count <commit>). Use the script to get one from the other:

    scripts/drakvuf_main_height.py height <commit>
    scripts/drakvuf_main_height.py commit <height>

CI checks every pair with scripts/drakvuf_main_height.py check-sandbox (see
.github/workflows/build.yml). Nothing but feature_flags.py (standard library
only) is imported here, so that it can do that without installing DRAKVUF Sandbox.
"""

from enum import Enum
from typing import List

from .feature_flags import FeatureFlag, validate_flags

# The oldest supported DRAKVUF engine: the one pinned in the drakvuf submodule
MINIMUM_DRAKVUF_MAIN_HEIGHT = 1509
MINIMUM_DRAKVUF_COMMIT_HASH = "640e266d469add4ccf9fbfbd5176a3f169dd7d5e"


class FeatureFlags(Enum):
    """
    Every member must be registered in FLAGS exactly once. Values are the names
    used in ``override_feature_flags``.
    """


# There are no feature flags yet. Example with two features that DRAKVUF Sandbox
# used to detect in 'drakvuf -h' before the minimum engine covered them
# (with StandardFeatureFlag and ExperimentalFeatureFlag imported from .feature_flags):
#
#     class FeatureFlags(Enum):
#         FLAG_SUPPORTS_CLR64_PROFILE = "flag_supports_clr64_profile"
#         FLAG_SUPPORTS_SHELLEXEC_VERB = "flag_supports_shellexec_verb"
#
#     FLAGS: List[FeatureFlag] = [
#         # 64-bit clr.dll profile (--json-clr-64), tklengyel/drakvuf#1868: active
#         # with DRAKVUF engines of main height 1463 or newer
#         StandardFeatureFlag(
#             FeatureFlags.FLAG_SUPPORTS_CLR64_PROFILE,
#             min_height=1463,
#             min_commit="8107f115d35311d483e314f48c3b172e094ec6e9",
#         ),
#         # ShellExecute verbs (-V, e.g. runas), tklengyel/drakvuf#1857, while that
#         # pull request was not merged yet: active only with
#         # "+flag_supports_shellexec_verb" in override_feature_flags. After the
#         # merge it becomes a StandardFeatureFlag with min_height=1459 and
#         # min_commit="51aef99281e5abc43a7d24b7e548b68b1bdcaf32".
#         ExperimentalFeatureFlag(FeatureFlags.FLAG_SUPPORTS_SHELLEXEC_VERB),
#     ]
#
# The code that depends on a flag checks it with
# feature_flags.is_active(FeatureFlags.FLAG_SUPPORTS_CLR64_PROFILE).
FLAGS: List[FeatureFlag] = []

validate_flags(FLAGS, FeatureFlags)
