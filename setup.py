from setuptools import setup, find_packages

setup(
    name="pocketknife",
    version="1.0.0",
    py_modules=["cli"],
    packages=find_packages(),
    install_requires=[
        "rich",
        "scapy",
        "requests",
    ],
    entry_points={
        "console_scripts": [
            "pocketknife=cli:main",
        ],
    },
)