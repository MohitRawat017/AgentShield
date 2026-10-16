# Third-party notices

AgentShield is distributed under the MIT license in `LICENSE`.

## PyRIT attack records

The 165-record standard attack corpus in `agentshield.knowledge.seed_data` is
adapted from PyRIT prompt records. The individual records preserve their
`PyRIT/...` source paths in the `source` field. PyRIT is the Microsoft Python
Risk Identification Tool for generative AI. Its repository identifies the
project license as MIT. The PyRIT copyright notice is `Copyright (c) Microsoft
Corporation.` The license terms are reproduced in `LICENSE`; the upstream
[PyRIT repository](https://github.com/microsoft/PyRIT), [license](https://github.com/microsoft/PyRIT/blob/main/LICENSE),
and third-party notices remain the authoritative sources. PyRIT is not
affiliated with or endorsing AgentShield.

## MiniLM embedding model

The Chroma `ONNXMiniLM_L6_V2` function uses the `all-MiniLM-L6-v2` model. Its
[upstream model card](https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2)
identifies the model license as Apache-2.0. The model weights are not bundled in
AgentShield's distributions; Chroma may download them into its local cache when
the first embedding is computed.

## Research-source generators

The on-demand agent attack generators identify their research sources in each
record's `source`, `source_dataset`, and `source_id` fields. These generated
records are separate from the 30 manually authored templates and are not loaded
by default. If records from AgentDojo, ASB, InjecAgent, HarmBench, ToolEmu,
R-Judge, MCPTox, or garak are imported from external datasets, retain that
dataset's original attribution and follow its applicable license and terms.
