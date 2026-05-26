from setuptools import setup, find_packages

setup(
    name="BoundaryTrace_runner",
    version="0.3.0",
    packages=find_packages(),
    install_requires=[
        "requests>=2.28.0",
        "pyyaml>=6.0",
        "click>=8.1.0",
        "matplotlib>=3.6.0",
        "numpy>=1.24.0",
        "fastapi>=0.100.0",
        "uvicorn>=0.22.0",
        "pydantic>=2.0.0",
    ],
    entry_points={
        "console_scripts": [
            "BoundaryTrace=BoundaryTrace_runner.cli:main",
        ]
    },
)


