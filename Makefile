.PHONY: install generate train train-unsw detect evaluate-unsw crossdataset ml-vs-rules dashboard test clean

install:
	pip install -e ".[dev]"

generate:
	python scripts/generate_sample_data.py

train:
	python scripts/train_models.py --data synthetic

train-unsw:
	python scripts/train_models.py --data unsw

detect:
	python scripts/run_detection.py --data synthetic

detect-unsw:
	python scripts/run_detection.py --data unsw

evaluate-unsw:
	python scripts/evaluate_unsw.py

crossdataset:
	python scripts/run_cross_dataset.py

ml-vs-rules:
	python scripts/run_ml_vs_rules.py

dashboard:
	streamlit run dashboard/app.py --server.port 8501

test:
	pytest tests/ -v --tb=short

clean:
	rm -rf data/processed/* data/cache/*.db models/*.joblib __pycache__ .pytest_cache

# Full pipelines
demo: generate train detect
	@echo "Demo pipeline complete. Run 'make dashboard' to view."

unsw: train-unsw evaluate-unsw
	@echo "UNSW-NB15 pipeline complete. Run 'make dashboard' to view."
