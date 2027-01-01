from setuptools import find_packages, setup

setup(
    name="kral",
    version="2.0.0",
    description="Scoped security audit, recon automation, OWASP Top 10 checklist, threat modeling and bug reporting CLI for authorized web application assessments.",
    packages=find_packages(include=["kral", "kral.*"]),
    python_requires=">=3.9",
    entry_points={"console_scripts": ["kral=kral.cli:main"]},
)
