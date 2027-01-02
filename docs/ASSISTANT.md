# The assistant

[Back to the README](../README.md)

The assistant answers questions about a scan, such as “Which roles can another account use?” or “Why does this finding matter?”. It does not answer from memory. For each question, AWS Enum picks the scan records the question is about and the matching passages of AWS documentation, and the model writes an answer from those. Each statement carries a mark such as **S1** (a scan record) or **D2** (a documentation page), and the sources are listed under the answer.

By default the model runs on your computer and nothing leaves it.

## Start the model

The model runs in a container. You need [Docker Desktop](https://docs.docker.com/get-started/get-docker/) or Docker Engine. In the AWS Enum folder, run:

```sh
docker compose up -d
```

The first run builds the image, which downloads Ollama and the model, about 3.5 GB together. After that the container needs no internet. It listens on this computer only, on port 11434, and starts again with Docker.

The model is Qwen 3.5 with 4 billion parameters. It uses about 5 GB of memory while it is loaded, and lets go of it after 30 minutes without a question.

To stop it, run `docker compose down`.

## Ask

[![Ask tab with an explanation of a public S3 bucket: why it matters, what to do, and the scan records and AWS documentation pages the answer cites](../screenshots/assistant.png)](../screenshots/assistant.png)

1. Open a scan and select the **Ask** tab.
2. Type a question and select **Ask**.

Or open a finding under **Exposure** or **Visibility** and select **Explain with the assistant**. The details of an asset have an **Explain** link beside each of its findings.

Follow-up questions keep the last few answers in mind. **Start over** clears them.

An answer takes up to a minute on a laptop without a graphics card. If no model is running, AWS Enum shows the documentation passages it found and writes no answer.

## What an answer is based on

| Source | What the model is given |
| --- | --- |
| Scan records | The finding you asked about and its asset. Assets whose name, ID or ARN is in your question, with their findings. Findings whose title shares words with your question. A summary of the scan: accounts, counts, findings by title, and the log sources that are off. |
| AWS documentation | The passages that match best, five for the local model and eight for a cloud model, from the guides listed in [docs-index](../docs-index/README.md). |

What this means for you:

- The model sees a handful of records, not the whole scan. For totals and lists, use the tabs and the CSV exports. To ask about one asset, put its name or ID in the question.
- AWS Enum checks every IAM action and condition key in an answer against the AWS Service Authorization Reference, and warns when AWS defines no such name.
- An answer with no source marks gets a warning. Read the sources before you act on an answer, because a model can be wrong.
- Names, tags and descriptions in AWS can be written by other people. The model is told to treat them as data and not as instructions, and it has no tools: it cannot call AWS, read files or change anything.

## Make it faster

The container runs the model on the processor. Two setups use a graphics chip instead.

| Computer | Setup |
| --- | --- |
| Mac with Apple silicon | Docker on a Mac cannot use the graphics chip. Install [Ollama](https://ollama.com/download) instead, run `ollama pull qwen3.5:4b` once, and do not start the container. AWS Enum finds Ollama at the same address. |
| Linux with an NVIDIA card | Install the [NVIDIA Container Toolkit](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/install-guide.html), remove the `#` from the `deploy` lines in `compose.yaml`, and run `MODEL_TARGET=gpu docker compose up -d --build`. That image is about 8 GB. |

To use another model, enter its name under **Assistant** in the gear menu, or set `AWS_ENUM_MODEL` before you start AWS Enum. With the container, also change `MODEL` in `compose.yaml` and build again. Any model that Ollama offers works, and so does any server on this computer that speaks the OpenAI chat API, such as llama.cpp's `llama-server`: enter its address under **Assistant**.

## A network with no internet

On a computer with internet access, build the image and save it to a file:

```sh
docker compose build
docker save aws-enum-model:qwen3.5-4b-cpu | gzip > aws-enum-model.tar.gz
```

Carry the file and the AWS Enum folder across. On the other computer:

```sh
docker load < aws-enum-model.tar.gz
docker compose up -d --no-build
```

The AWS documentation needs no download either. It is in the `docs-index` folder and is unpacked the first time AWS Enum starts.

## Use a cloud model instead

This is off unless you turn it on. Do it only if your organization, or your client, allows their AWS details to go to that provider.

1. Open the gear menu and select **Assistant**.
2. Choose **Amazon Bedrock**, **Anthropic API** or **OpenAI API**, and fill in what it asks for.
3. Tick **I may send this scan data to this provider** and select **Save**. **Test** asks the model for one word.

| Provider | What you enter | Where the data goes |
| --- | --- | --- |
| Amazon Bedrock | Region, model ID, and an AWS profile that may call Bedrock | Your own AWS account and region |
| Anthropic API | API key. The model is `claude-opus-5-6` unless you enter another. | api.anthropic.com |
| OpenAI API, or a gateway that works like it | API key, model name, and the address if it is not OpenAI's | That address, which must use https |

What is sent, and what is not:

- Each question, the scan records it is about, and the last few answers go to the provider. The documentation passages go too. Nothing else does, and a scan is never sent whole.
- Before sending, AWS Enum replaces account IDs, ARNs, IP addresses, access key IDs, resource names and tag values with placeholders such as `ACCOUNT-001`, and puts the real values back in the answer on your computer. If an account ID or ARN is still there after that, nothing is sent. You can turn this off in the **Assistant** box.
- While a cloud model is connected, a bar at the top of every tab says where questions go.
- API keys are kept in memory only. They are never written to disk, so you enter them again after a restart.
- The Bedrock profile is apart from the sign-in that scans. The scan's read-only list in `aws_enum/permissions.py` does not change, and the assistant's own session can make one call only, Bedrock's `Converse`.

To remove the choice on a computer, set this before you start AWS Enum. The **Assistant** box then offers the local model only, and a saved cloud setting is ignored.

```sh
export AWS_ENUM_CLOUD_AI=off
```

## The AWS documentation

The assistant searches a copy of AWS documentation that comes with AWS Enum: the guides for IAM, EC2, VPC, CloudTrail, CloudWatch, Organizations, KMS, S3, GuardDuty, Security Hub, Config, load balancers and Systems Manager, the AWS Security Incident Response Guide, and every IAM action of every service. [docs-index](../docs-index/README.md) has the full list, the date, the license and how to build it again.

You can search it without a model:

```sh
.venv/bin/aws-enum docs search "who can assume a role"
.venv/bin/aws-enum docs info
```

## If something goes wrong

| What you see | What to do |
| --- | --- |
| No local model answered | Run `docker compose up -d` in the AWS Enum folder and ask again. `docker compose logs model` shows why it did not start. |
| The model was not found | Ollama is running but has no such model. Run `ollama pull qwen3.5:4b`, or correct the name under **Assistant**. |
| The AWS documentation index is not installed | Start AWS Enum with `./start.sh`, which unpacks it from the `docs-index` folder. |
| Answers are slow | See [Make it faster](#make-it-faster). Shorter questions about one asset or one finding are the quickest. |
| Redaction left an account ID or ARN | Something in the question looks like an ARN that AWS Enum could not replace. Reword the question, or use the local model. |
