"""
Setup script for Digital Forensics Suite
"""

from setuptools import setup, find_packages
import os

# Read README
with open('README.md', 'r', encoding='utf-8') as f:
    long_description = f.read()

# Read requirements
with open('requirements.txt', 'r', encoding='utf-8') as f:
    requirements = [line.strip() for line in f if line.strip() and not line.startswith('#')]

setup(
    name='forensics-suite',
    version='1.0.0',
    author='Digital Forensics Team',
    author_email='forensics@example.com',
    description='Comprehensive Digital Forensics Suite for Evidence Acquisition and Analysis',
    long_description=long_description,
    long_description_content_type='text/markdown',
    url='https://github.com/yourusername/forensics-suite',
    packages=find_packages(),
    classifiers=[
        'Development Status :: 4 - Beta',
        'Intended Audience :: Information Technology',
        'Topic :: Security',
        'Topic :: System :: Forensics',
        'License :: OSI Approved :: MIT License',
        'Programming Language :: Python :: 3',
        'Programming Language :: Python :: 3.8',
        'Programming Language :: Python :: 3.9',
        'Programming Language :: Python :: 3.10',
        'Programming Language :: Python :: 3.11',
    ],
    python_requires='>=3.8',
    install_requires=requirements,
    entry_points={
        'console_scripts': [
            'forensics-suite=forensics_suite.cli:main',
            'forensics-web=forensics_suite.web.app:main',
        ],
    },
    include_package_data=True,
    package_data={
        'forensics_suite': [
            'data/templates/*',
            'data/yara_rules/*',
        ],
    },
    extras_require={
        'dev': [
            'pytest>=7.4.3',
            'pytest-cov>=4.1.0',
            'black>=23.12.1',
            'flake8>=6.1.0',
        ],
        'full': [
            'volatility3',
            'plaso',
        ],
    },
    project_urls={
        'Bug Reports': 'https://github.com/yourusername/forensics-suite/issues',
        'Documentation': 'https://forensics-suite.readthedocs.io/',
        'Source': 'https://github.com/yourusername/forensics-suite',
    },
)
