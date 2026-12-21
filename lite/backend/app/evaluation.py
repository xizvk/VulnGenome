"""Public evaluator for the repository's saved investigation."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from shutil import copytree

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .config import LITE_ROOT
from .services.intelligence import answer_question, extract_yara
from .services.reporting import json_report, render_html

QUESTIONS = (
    'Why is the vulnerable binary flagged?',
    'What does the patch change?',
    'Does this mean the program is safe?',
    'What is the inferred buffer capacity?',
)
FRONTEND = LITE_ROOT / 'frontend'


class Question(BaseModel):
    question: str = Field(min_length=1, max_length=500)


def load_record() -> dict:
    return json.loads((LITE_ROOT / 'examples' / 'demo-investigation.json').read_text(encoding='utf-8'))


def evaluation_page(mode: str) -> str:
    page = (FRONTEND / 'index.html').read_text(encoding='utf-8')
    return page.replace('<body>', f'<body data-evaluation="{mode}">', 1)


def create_app() -> FastAPI:
    record = load_record()
    result = record['result']
    intelligence = result['intelligence']
    app = FastAPI(title='VulnGenome evaluation', docs_url=None, redoc_url=None, openapi_url=None)
    app.mount('/assets', StaticFiles(directory=FRONTEND / 'assets'), name='assets')

    def require_record(job_id: str) -> None:
        if job_id != record['id']:
            raise HTTPException(404, 'Investigation not found')

    @app.get('/', response_class=HTMLResponse)
    def dashboard():
        return evaluation_page('hosted')

    @app.get('/api/v1/health')
    def health():
        return {'status': 'ok', 'evaluation': 'saved'}

    @app.get('/api/v1/analyses')
    def analyses():
        return {'items': [{k: v for k, v in record.items() if k not in {'result', 'intelligence'}}]}

    @app.get('/api/v1/analyses/{job_id}')
    def analysis(job_id: str):
        require_record(job_id)
        return record

    @app.get('/api/v1/analyses/{job_id}/intelligence')
    def briefing(job_id: str):
        require_record(job_id)
        return intelligence

    @app.post('/api/v1/analyses/{job_id}/intelligence/ask')
    def ask(job_id: str, request: Question):
        require_record(job_id)
        return answer_question(result, request.question, allow_hosted=False)

    @app.post('/api/v1/analyses/{job_id}/intelligence/yara')
    def draft_rule(job_id: str):
        require_record(job_id)
        return extract_yara(result, allow_hosted=False)

    @app.get('/api/v1/analyses/{job_id}/report')
    def download(job_id: str, format: str = Query('json', pattern='^(json|html)$')):
        require_record(job_id)
        headers = {'Content-Disposition': f'attachment; filename="vulngenome-report.{format}"'}
        if format == 'html':
            return HTMLResponse(render_html(record, intelligence), headers=headers)
        return Response(json_report(record, intelligence), media_type='application/json', headers=headers)

    return app


def build_static(output: Path) -> None:
    record = load_record()
    result = record['result']
    intelligence = result['intelligence']
    copytree(FRONTEND / 'assets', output / 'assets', dirs_exist_ok=True)
    (output / 'index.html').write_text(evaluation_page('snapshot'), encoding='utf-8')
    demo = output / 'evaluation'
    demo.mkdir(exist_ok=True)
    bundle = {
        'record': record,
        'answers': {question: answer_question(result, question, allow_hosted=False) for question in QUESTIONS},
        'yara': extract_yara(result, allow_hosted=False),
    }
    (demo / 'data.json').write_text(json.dumps(bundle, ensure_ascii=False), encoding='utf-8')
    (demo / 'report.json').write_bytes(json_report(record, intelligence))
    (demo / 'report.html').write_text(render_html(record, intelligence), encoding='utf-8')
    (output / '_headers').write_text(
        '/evaluation/report.json\n  Content-Disposition: attachment; filename="vulngenome-report.json"\n'
        '/evaluation/report.html\n  Content-Disposition: attachment; filename="vulngenome-report.html"\n',
        encoding='utf-8',
    )


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Build the static evaluation site')
    parser.add_argument('output', type=Path)
    build_static(parser.parse_args().output)
