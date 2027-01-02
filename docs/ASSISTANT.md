# The assistant

[Back to the README](../README.md)

The assistant explains what a scan found. It does not answer from memory. For each finding or question, AWS Enum picks the scan records it is about and the matching passages of AWS documentation, and the answer is made from those. Each statement carries a mark such as **S1** (a scan record) or **D2** (a documentation page), and the sources are listed under the answer.

It works in two ways. The built-in assistant is the default and needs nothing. A model is optional.

| | Built-in assistant | With a model |
| --- | --- | --- |
| **Explain with the assistant** on a finding | Put together by fixed rules, at once | Written by the model, in 10 to 25 seconds in our tests |
| The **Ask** tab | Shows what matches your words in the scan and in the AWS documentation | Answers questions in your own words |
| What you need | Nothing: it is part of AWS Enum | Docker or Ollama, a download of about 8 GB, and about 5.5 GB of memory |
| What leaves your computer | Nothing | Nothing with a model on your computer |

## The built-in assistant

Open a finding under **Exposure** or **Visibility** and select **Explain with the assistant**. The details of an asset have an **Explain** link beside each of its findings.

[![Ask tab with the built-in explanation of an instance that is open to the internet: what the scan found, why it matters here, what to do, and its sources](../screenshots/assistant-built-in.png)](../screenshots/assistant-built-in.png)

The explanation has four parts:

| Part | What it says |
| --- | --- |
| What the scan found | The finding, its severity, and the asset, account and region it is on. |
| Why it matters here | What the scan recorded about that asset: whether it is internet-facing, the role it runs with, whether it is an administrator, its tags and description, and the other findings on it. Then the log sources that the scan found missing in the same account, because they decide whether you could see the asset being used. A finding about a whole account says how many assets that account has. |
| What to do | The next step for this finding and for the other findings on the same asset. |
| AWS documentation that matches | The passages of AWS documentation that match the finding best. A word search chooses them, so check that each one fits. |

No AI model is involved. The same scan always gives the same explanation, and the wording comes from the scan and from fixed sentences in `aws_enum/builtin.py`.

The built-in assistant does not answer a question in your own words. Type in the **Ask** tab and it shows the findings and assets that your words name, each with an **Explain** button, and the documentation passages that match.

## Add a model

A model writes each explanation in its own words and answers what you type in the **Ask** tab, such as “Which roles can another account use?”.

### Start the model

The model runs in a container. You need [Docker Desktop](https://docs.docker.com/get-started/get-docker/) or Docker Engine. In the AWS Enum folder, run:

```sh
docker compose up -d
```

Then open the gear menu, select **Assistant**, choose **Model on this computer** and select **Save**. **Test** asks the model for one word.

The first run builds the image. It downloads about 8 GB: Ollama's own image, 3.5 GB, which is only needed for the build, and the model, 4.6 GB. The image that stays is about 5 GB. After that the container needs no internet. It listens on this computer only, on port 11434, and starts again with Docker.

The model is Gemma 4 E2B, the smaller of Google's two small Gemma 4 models, under the Apache 2.0 license. It uses about 5.5 GB of memory while it is loaded, and lets go of it after 30 minutes without a question.

The container starts Ollama with its cloud features off (`OLLAMA_NO_CLOUD=1`). Left on, Ollama asks ollama.com for its lists of models when it starts. With them off, we saw no request leave the container.

To stop it, run `docker compose down`. While the model is not running, the built-in assistant explains findings in its place and says so.

### Ask

[![Ask tab with a model's explanation of a public EBS snapshot: why it matters, what to do, and the scan records and AWS documentation pages the answer cites](../screenshots/assistant.png)](../screenshots/assistant.png)

1. Open a scan and select the **Ask** tab.
2. Type a question and select **Ask**.

**Explain with the assistant** on a finding now asks the model too.

Follow-up questions keep the last few answers in mind. **Start over** clears them.

In our tests an answer took 10 to 25 seconds on four processor cores without a graphics card. A slower computer takes longer.

### What a model's answer is based on

| Source | What the model is given |
| --- | --- |
| Scan records | The finding you asked about and its asset. Assets whose name, ID or ARN is in your question, with their findings. Findings whose title shares words with your question. A summary of the scan: accounts, counts, findings by title, and for each log source that is off somewhere, where it is off and where it is on. |
| AWS documentation | The passages that match best, five for the local model and eight for a cloud model, from the guides listed in [docs-index](../docs-index/README.md). |

What this means for you:

- The model sees a handful of records, not the whole scan. For totals and lists, use the tabs and the CSV exports. To ask about one asset, put its name or ID in the question.
- AWS Enum checks every IAM action and condition key in an answer against the AWS Service Authorization Reference, and warns when AWS defines no such name.
- An answer with no source marks gets a warning. Read the sources before you act on an answer, because a model can be wrong.
- Names, tags and descriptions in AWS can be written by other people. The model is told to treat them as data and not as instructions, and it has no tools: it cannot call AWS, read files or change anything.

### Make it faster

The container runs the model on the processor. Two setups use a graphics chip instead.

| Computer | Setup |
| --- | --- |
| Mac with Apple silicon | Docker on a Mac cannot use the graphics chip. Install [Ollama](https://ollama.com/download) instead, run `ollama pull gemma4:e2b` once, and do not start the container. AWS Enum finds Ollama at the same address. Ollama installed this way contacts ollama.com on its own unless you set `OLLAMA_NO_CLOUD=1` for it. |
| Linux with an NVIDIA card | Install the [NVIDIA Container Toolkit](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/install-guide.html), remove the `#` from the `deploy` lines in `compose.yaml`, and run `MODEL_TARGET=gpu docker compose up -d --build`. That image is about 9 GB. |

To use another model, enter its name under **Assistant** in the gear menu, or set `AWS_ENUM_MODEL` before you start AWS Enum. With the container, also change `MODEL` and the image name in `compose.yaml` and build again. Any model that Ollama offers works, and so does any server on this computer that speaks the OpenAI chat API, such as llama.cpp's `llama-server`: enter its address under **Assistant**.

### Which model

We tried seven small models from companies in the United States on the same questions about a scan, and graded each answer against the scan and the documentation it was given. Gemma 4 made the fewest mistakes.

| Model | What to know |
| --- | --- |
| `gemma4:e2b`, the default | A 4.6 GB download and about 5.5 GB of memory. The quickest of those we tried. |
| `gemma4:e4b` | Made fewer mistakes than the default in our test, and took about twice as long. A 6.6 GB download and about 8 GB of memory, so use it on a computer with 16 GB or more. |

A small model can still misread a record. The sources under each answer are there so that you can check it.

## A network with no internet

The built-in assistant and the AWS documentation need nothing from the internet. Only the model has to be carried across. On a computer with internet access, build the image and save it to a file:

```sh
docker compose build
docker save aws-enum-model:gemma4-e2b-cpu | gzip > aws-enum-model.tar.gz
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

To remove the choice on a computer, set this before you start AWS Enum. The **Assistant** box then offers the built-in assistant and the local model only, and a saved cloud setting is ignored.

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
| No local model answered | The built-in assistant explained the finding instead. To get the model back, run `docker compose up -d` in the AWS Enum folder and ask again. `docker compose logs model` shows why it did not start. |
| A question in your own words needs an AI model | No model is chosen. See [Add a model](#add-a-model), or use **Explain with the assistant** on a finding. |
| The model was not found | Ollama is running but has no such model. Run `ollama pull gemma4:e2b`, or correct the name under **Assistant**. |
| The AWS documentation index is not installed | Start AWS Enum with `./start.sh`, which unpacks it from the `docs-index` folder. |
| Answers are slow | See [Make it faster](#make-it-faster). Shorter questions about one asset or one finding are the quickest. |
| Redaction left an account ID or ARN | Something in the question looks like an ARN that AWS Enum could not replace. Reword the question, or use the local model. |
