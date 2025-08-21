FROM public.ecr.aws/lambda/python:3.12

# Set working directory inside the container
WORKDIR ${LAMBDA_TASK_ROOT}

# Copy requirements.txt first for caching
COPY src/requirements.txt .

# Install dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy all source code into the container under 'src'
COPY src/ ./src/

# Use the existing 'sbx_user1051' user that comes with AWS Lambda images
USER sbx_user1051

# Set the CMD to your Lambda handler
CMD [ "src.handler.handler" ]
