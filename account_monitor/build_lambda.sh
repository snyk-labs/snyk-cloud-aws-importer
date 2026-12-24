#
# © 2023 Snyk Limited
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
#!/bin/bash

set -euo pipefail

# Always run relative to this script so it works from any directory (e.g. Terraform)
cd "$(dirname "$0")"

# Start from a clean state
rm -rf _package lambda-account-monitor-package.zip

# Make a temporary folder for the package
mkdir _package

# Install package dependencies built for the Lambda runtime (Linux x86_64, Python 3.13), whatever the build machine is
pip3 install -r assets/lambda/requirements.txt --target ./_package \
    --platform manylinux2014_x86_64 --implementation cp --python-version 3.13 --only-binary=:all:

# Copy the lambda function itself to the package
cp assets/lambda/main.py ./_package

# Zip up the package dependencies
cd _package; zip -r ../lambda-account-monitor-package.zip *; cd ..

# Delete the temporary package folder
rm -rf ./_package