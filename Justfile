# Task runner (matches the original spec's `just up` / `just` workflow).
# Every command here is stdlib-only Python -- no docker, no npm install.

# Start the API server on http://127.0.0.1:8420
up:
    cd backend/src && python3 server.py

# Run the full backend test suite (57 tests)
test:
    cd backend && PYTHONPATH=src python3 -m unittest discover -s tests

# Run the narrated end-to-end lifecycle demo
demo:
    python3 examples/demo.py

# Open the frontend (point your browser at the printed path; the API
# must already be running via `just up` in another terminal)
frontend:
    @echo "Open frontend/index.html directly in a browser (API must be running: just up)"
