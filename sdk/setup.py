# SPDX-License-Identifier: Apache-2.0
from setuptools import setup, find_packages

setup(
    name="securecollab-sdk",
    version="0.1.0",
    packages=find_packages(),
    python_requires=">=3.11",
    install_requires=[
        "requests>=2.31.0",
        "tenseal>=0.3.15",
        "cryptography>=42.0.0",
        "click>=8.1.0",
        "numpy>=1.26.0",
    ],
    entry_points={"console_scripts": ["securecollab=securecollab.cli:main"]},
)
