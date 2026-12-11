.PHONY: test index-runbooks

test:
	cd backend && python -m pytest tests/test_api_regression.py tests/test_service_inventory.py tests/test_phase2_incidents.py tests/test_phase3_incidents.py tests/test_phase3_target_metrics.py tests/test_phase4_rag.py tests/test_dashboard_report.py tests/test_lab_router.py tests/test_event_detector.py -q

index-runbooks:
	cd backend && python -m knowledge.index_runbooks
