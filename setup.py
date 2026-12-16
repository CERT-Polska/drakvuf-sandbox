import os
from pathlib import Path

from setuptools import find_packages, setup

from drakrun.version import __version__

version = __version__
if os.getenv("DRAKRUN_VERSION_TAG"):
    version = version + "+" + os.getenv("DRAKRUN_VERSION_TAG")

setup(
    name="drakvuf-sandbox",
    version=version,
    description="DRAKRUN",
    package_dir={"drakrun": "drakrun"},
    packages=find_packages(),
    include_package_data=True,
    python_requires=">=3.12",
    install_requires=Path("requirements.txt").read_text().splitlines(),
    entry_points={
        "console_scripts": [
            "drakrun = drakrun.cli:main",
        ]
    },
    classifiers=[
        "Programming Language :: Python",
        "Operating System :: OS Independent",
    ],
)
