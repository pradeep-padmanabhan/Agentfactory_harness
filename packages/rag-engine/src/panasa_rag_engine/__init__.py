"""Panasa RAG engine (Step 6). Retrieval, ranking, reranking and evidence selection.

The Harness owns run authorisation, context trust and budgets; the Model Gateway owns
model invocation. This package never calls a model or the Harness.
"""

__version__ = "0.2.0"
