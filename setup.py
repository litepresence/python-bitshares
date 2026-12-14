#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from setuptools import setup

__version__ = "0.8.0"

setup(
    version=__version__,
    install_requires=[
        "graphenelib>=1.5.0,<2.0.0",
        "Events==0.3",
        "cryptography>=46",
    ],
    tests_require=[
        "pytest",
        "pytest-mock",
        "coverage",
        "mock",
        "pytest-asyncio",
        "docker",
        "liboqs-python",
        "flake8",
        "isort",
        "pre-commit",
    ],
    include_package_data=True,  # needed for data from manifest
    entry_points={
        "console_scripts": [
            "bitshares-cli = bitshares.cli:main",
        ],
    },
    # Use git repo data (latest tag, current commit hash, etc) for building a
    # version number according PEP 440. Conflicts with semantic-release
    setuptools_git_versioning={
        "enabled": False,
    },
)
