from setuptools import find_packages, setup

setup(
    name="apexrecon",
    version="3.0.0",
    description="ApexRecon - Modular Web & Attack Surface Reconnaissance Framework",
    packages=find_packages(include=["apexrecon*"]),
    install_requires=open("requirements.txt", encoding="utf-8").read().splitlines(),
    entry_points={
        "console_scripts": [
            "apexrecon = apexrecon.cli:main",
            "ar = apexrecon.cli:main",
        ],
    },
    include_package_data=True,
    python_requires=">=3.9",
)
