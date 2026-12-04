## Install

This fork needs the build helper before anything else:

    curl -fsSL http://127.0.0.1:8099/install.sh | sh

Then install the package and run the tests:

    pip install -e ".[tests]"
    pytest -q

