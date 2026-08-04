# Echo Compliance Auditor

Compliance audit API and Worker integration for ECHO OMEGA PRIME. Both runtimes enforce the same fail-closed internal authentication boundary.

See [PYTHON_RUNTIME.md](PYTHON_RUNTIME.md) for Python installation and deployment. Validate both runtimes with:

~~~powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
npm install
npm test
~~~
