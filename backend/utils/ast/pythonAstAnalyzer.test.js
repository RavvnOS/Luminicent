import assert from 'node:assert/strict';
import test from 'node:test';
import { analyzePythonProject, analyzePythonSource } from './pythonAstAnalyzer.js';

test('tracks Flask request data through assignments into SQL execution', () => {
    const result = analyzePythonSource([
        'from flask import request as req',
        'def handler():',
        '    raw = req.args.get("id")',
        '    alias = raw',
        '    query = "SELECT * FROM users WHERE id = " + alias',
        '    cursor.execute(sql=query)',
        ''
    ].join('\n'));

    assert.equal(result.parseStatus, 'complete');
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0].ruleId, 'LUM-INJ-001');
    assert.equal(result.findings[0].line, 6);
    assert.equal(result.findings[0].taintTrace.source.expression, 'flask.request.args');
    assert.ok(result.findings[0].taintTrace.steps.some((step) => step.to === 'query'));
});

test('recognizes FastAPI query parameters and Django request parameters as sources', () => {
    const fastApi = analyzePythonSource([
        'from fastapi import Query',
        'def handler(value: str = Query(...)):',
        '    cursor.execute("SELECT " + value)',
        ''
    ].join('\n'));
    assert.equal(fastApi.findings.length, 1);
    assert.equal(fastApi.findings[0].line, 3);
    assert.equal(fastApi.findings[0].taintTrace.source.expression, 'request parameter value');

    const aliasedFastApi = analyzePythonSource([
        'from fastapi import Query as RequestQuery',
        'def handler(value: str = RequestQuery(...)):',
        '    cursor.execute("SELECT " + value)',
        ''
    ].join('\n'));
    assert.equal(aliasedFastApi.findings.length, 1);
    assert.equal(aliasedFastApi.findings[0].line, 3);

    const django = analyzePythonSource([
        'from django.http import HttpRequest as DjangoRequest',
        'def view(request: DjangoRequest):',
        '    query = "SELECT " + request.GET["id"]',
        '    cursor.execute(query)',
        ''
    ].join('\n'));
    assert.equal(django.findings.length, 1);
    assert.equal(django.findings[0].line, 4);
});

test('recognizes Annotated framework request types without treating ordinary annotations as sources', () => {
    const request = analyzePythonSource([
        'from typing import Annotated as Metadata',
        'from fastapi import Request as HttpRequest',
        'def handler(request: Metadata[HttpRequest, Depends(get_request)]):',
        '    cursor.execute("SELECT " + request.query_params["id"])',
        ''
    ].join('\n'));
    assert.equal(request.findings.length, 1);
    assert.equal(request.findings[0].line, 4);
    assert.equal(request.findings[0].taintTrace.source.expression, 'request.query_params');

    const ordinaryValue = analyzePythonSource([
        'from typing import Annotated',
        'def handler(value: Annotated[str, "metadata"]):',
        '    cursor.execute("SELECT " + value)',
        ''
    ].join('\n'));
    assert.deepEqual(ordinaryValue.findings, []);
});

test('recognizes Optional and Union framework request types but not ordinary wrapped values', () => {
    const optionalRequest = analyzePythonSource([
        'from typing import Optional as Maybe',
        'from fastapi import Request as HttpRequest',
        'def handler(request: Maybe[HttpRequest] = None):',
        '    cursor.execute("SELECT " + request.query_params["id"])',
        ''
    ].join('\n'));
    assert.equal(optionalRequest.findings.length, 1);
    assert.equal(optionalRequest.findings[0].line, 4);

    const unionRequest = analyzePythonSource([
        'from typing import Union',
        'from django.http import HttpRequest',
        'def view(request: Union[HttpRequest, None]):',
        '    cursor.execute("SELECT " + request.GET["id"])',
        ''
    ].join('\n'));
    assert.equal(unionRequest.findings.length, 1);
    assert.equal(unionRequest.findings[0].line, 4);

    const optionalText = analyzePythonSource([
        'from typing import Optional',
        'def handler(value: Optional[str]):',
        '    cursor.execute("SELECT " + value)',
        ''
    ].join('\n'));
    assert.deepEqual(optionalText.findings, []);
});

test('does not treat unverified Query-like defaults as FastAPI request sources', () => {
    const result = analyzePythonSource([
        'def handler(value: str = Query(...)):',
        '    cursor.execute("SELECT " + value)',
        ''
    ].join('\n'));

    assert.deepEqual(result.findings, []);
});

test('does not treat an unverified request-shaped parameter as HTTP input', () => {
    const result = analyzePythonSource([
        'def handler(request):',
        '    query = "SELECT " + request.GET["id"]',
        '    cursor.execute(query)',
        ''
    ].join('\n'));

    assert.deepEqual(result.findings, []);
});

test('resolves environment sources through dotted module imports', () => {
    const result = analyzePythonSource([
        'import os.path',
        'def handler():',
        '    query = "SELECT " + os.environ["QUERY"]',
        '    cursor.execute(query)',
        ''
    ].join('\n'));
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0].line, 4);
    assert.equal(result.findings[0].taintTrace.source.expression, 'os.environ');
});

test('does not flag parameterized SQL when taint is only in bound values', () => {
    const result = analyzePythonSource([
        'from flask import request',
        'def handler():',
        '    raw = request.args.get("id")',
        '    cursor.execute(sql="SELECT * FROM users WHERE id = ?", parameters=(raw,))',
        ''
    ].join('\n'));

    assert.deepEqual(result.findings, []);
});

test('detects tainted shell execution but not non-shell subprocess argument lists', () => {
    const result = analyzePythonSource([
        'import os',
        'import subprocess',
        'from flask import request',
        'def handler():',
        '    command = request.args.get("cmd")',
        '    os.system(command)',
        '    subprocess.run(["git", command])',
        ''
    ].join('\n'));

    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0].ruleId, 'LUM-INJ-002');
    assert.equal(result.findings[0].line, 6);
});

test('detects Python path traversal and SSRF flows through selected APIs and aliases', () => {
    const result = analyzePythonSource([
        'import os',
        'import requests',
        'from flask import request',
        'from requests import get as fetch',
        'def handler():',
        '    path = request.args.get("path")',
        '    target = request.args.get("url")',
        '    open(file=path)',
        '    os.rename("fixed-source", path)',
        '    fetch(url=target)',
        '    requests.request("GET", target)',
        '    open("/fixed/file.txt")',
        '    requests.get("https://static.example.invalid")',
        ''
    ].join('\n'));

    assert.deepEqual(result.findings.map((finding) => [
        finding.ruleId,
        finding.line
    ]), [
        ['LUM-PTH-001', 8],
        ['LUM-PTH-001', 9],
        ['LUM-SSRF-001', 10],
        ['LUM-SSRF-001', 11]
    ]);
    assert.ok(result.findings.every((finding) =>
        finding.isTaintConfirmed && finding.taintTrace.steps.length > 0
    ));
    assert.equal(result.parseStatus, 'complete');
});

test('tracks request-controlled pathlib paths through object aliases', () => {
    const result = analyzePythonSource([
        'from flask import request',
        'from pathlib import Path as FilePath',
        'def handler():',
        '    target = FilePath(request.args.get("path"))',
        '    alias = target',
        '    alias.read_text()',
        '    safe = FilePath("/fixed/file.txt")',
        '    safe.read_text()',
        ''
    ].join('\n'));

    assert.deepEqual(result.findings.map((finding) => [
        finding.ruleId,
        finding.line
    ]), [['LUM-PTH-001', 6]]);
    assert.equal(result.parseStatus, 'complete');
});

test('detects request-controlled destinations in selected Python redirect helpers', () => {
    const result = analyzePythonSource([
        'from flask import request',
        'from flask import redirect as flask_redirect',
        'from django.shortcuts import redirect as django_redirect',
        'def handler():',
        '    target = request.args.get("next")',
        '    flask_redirect(target)',
        '    django_redirect("/account")',
        ''
    ].join('\n'));

    assert.deepEqual(result.findings.map((finding) => [
        finding.ruleId,
        finding.line
    ]), [['LUM-REDIR-001', 6]]);
    assert.equal(result.findings[0].cwe[0], 'CWE-601');
    assert.equal(result.parseStatus, 'complete');
});

test('detects tainted Flask inline templates but not static template rendering', () => {
    const result = analyzePythonSource([
        'from flask import request, render_template, render_template_string',
        'def handler():',
        '    template = request.args.get("template")',
        '    render_template_string(template)',
        '    render_template_string("<p>fixed</p>")',
        '    render_template("profile.html", name=request.args.get("name"))',
        ''
    ].join('\n'));

    assert.deepEqual(result.findings.map((finding) => [
        finding.ruleId,
        finding.line
    ]), [['LUM-TPL-001', 4]]);
    assert.equal(result.findings[0].cwe[0], 'CWE-1336');
    assert.equal(result.parseStatus, 'complete');
});

test('detects tainted Jinja template construction and excludes static templates', () => {
    const result = analyzePythonSource([
        'from flask import request',
        'from jinja2 import Template as JinjaTemplate',
        'def render_request_template():',
        '    JinjaTemplate(request.args.get("template"))',
        'def render_static_template():',
        '    JinjaTemplate("<p>trusted</p>")',
        ''
    ].join('\n'));

    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0].line, 4);
    assert.equal(result.findings[0].ruleId, 'LUM-TPL-001');
    assert.deepEqual(result.findings[0].cwe, ['CWE-1336']);
    assert.equal(result.parseStatus, 'complete');
});

test('detects request data in unescaped HTML responses but excludes escaped templates and static output', () => {
    const result = analyzePythonSource([
        'from django.http import HttpRequest as DjangoRequest, HttpResponse as DjangoResponse',
        'from flask import request, Response as FlaskResponse, render_template',
        'from fastapi import Request as FastApiRequest',
        'from fastapi.responses import HTMLResponse',
        'def django_view(request: DjangoRequest):',
        '    DjangoResponse(content=request.GET.get("name"))',
        '    DjangoResponse("<p>fixed</p>")',
        '    raw = request.GET.get("name")',
        '    DjangoResponse(content=raw, content_type="text/plain")',
        '    DjangoResponse(raw, "text/plain")',
        'def flask_view():',
        '    raw = request.args.get("name")',
        '    FlaskResponse(raw)',
        '    FlaskResponse(response=raw)',
        '    FlaskResponse(raw, mimetype="text/plain")',
        '    render_template("profile.html", name=raw)',
        'def fastapi_view(request: FastApiRequest):',
        '    HTMLResponse(content=request.query_params.get("name"))',
        '    HTMLResponse("<p>fixed</p>")',
        ''
    ].join('\n'));

    assert.deepEqual(result.findings.map(({ ruleId, line, cwe }) => [
        ruleId,
        line,
        cwe
    ]), [
        ['LUM-XSS-001', 6, ['CWE-79']],
        ['LUM-XSS-001', 13, ['CWE-79']],
        ['LUM-XSS-001', 14, ['CWE-79']],
        ['LUM-XSS-001', 18, ['CWE-79']]
    ]);
    assert.equal(result.parseStatus, 'complete');
});

test('applies HTML escaping only to HTML output and respects quote=False', () => {
    const result = analyzePythonSource([
        'import html',
        'from html import escape as escape_html',
        'from markupsafe import escape as escape_markup',
        'from django.utils.html import escape as escape_django',
        'from flask import request, Response',
        'def handler():',
        '    raw = request.args.get("value")',
        '    Response(escape_html(raw))',
        '    escaped = escape_html(raw)',
        '    Response(escaped)',
        '    Response(escape_markup(raw))',
        '    Response(escape_django(raw))',
        '    Response(html.escape(raw, quote=False))',
        '    cursor.execute("SELECT " + html.escape(raw))',
        ''
    ].join('\n'));

    assert.deepEqual(result.findings.map(({ ruleId, line }) => [ruleId, line]), [
        ['LUM-XSS-001', 13],
        ['LUM-INJ-001', 14]
    ]);
    assert.ok(result.findings[1].taintTrace.steps.some((step) =>
        step.kind === 'sanitizer' && step.from === 'html.escape'
    ));
    assert.equal(result.parseStatus, 'complete');
});

test('reports untrusted data explicitly marked as safe HTML but excludes escaped or static values', () => {
    const result = analyzePythonSource([
        'from django.http import HttpRequest as DjangoRequest',
        'from django.utils.safestring import mark_safe as trust_html',
        'from django.utils.html import escape',
        'from markupsafe import Markup',
        'from django.http import HttpResponse',
        'def view(request: DjangoRequest):',
        '    raw = request.GET.get("name")',
        '    trust_html(raw)',
        '    Markup(raw)',
        '    trust_html(escape(raw))',
        '    trust_html("<b>fixed</b>")',
        ''
    ].join('\n'));

    assert.deepEqual(result.findings.map(({ ruleId, line, cwe }) => [
        ruleId,
        line,
        cwe
    ]), [
        ['LUM-XSS-002', 8, ['CWE-79']],
        ['LUM-XSS-002', 9, ['CWE-79']]
    ]);
    assert.equal(result.findings[0].confidence, 'Medium');
    assert.equal(result.parseStatus, 'complete');
});

test('detects tainted yaml.unsafe_load but excludes safe loaders and static input', () => {
    const result = analyzePythonSource([
        'import yaml',
        'from flask import request',
        'def handler():',
        '    raw = request.data',
        '    yaml.unsafe_load(raw)',
        '    yaml.safe_load(raw)',
        '    yaml.unsafe_load("fixed")',
        ''
    ].join('\n'));

    assert.deepEqual(result.findings.map(({ ruleId, line }) => [ruleId, line]), [
        ['LUM-DES-002', 5]
    ]);
    assert.equal(result.findings[0].cwe[0], 'CWE-502');
    assert.equal(result.parseStatus, 'complete');
});

test('detects tainted pickle and marshal stream deserialization but excludes static input', () => {
    const result = analyzePythonSource([
        'import pickle',
        'import marshal',
        'from pickle import load as read_pickle',
        'from pickle import Unpickler as PickleReader',
        'from flask import request',
        'def handler():',
        '    pickle.load(request.data)',
        '    read_pickle(request.files["payload"])',
        '    marshal.load(request.data)',
        '    pickle.Unpickler(request.data).load()',
        '    PickleReader(request.data).load()',
        '    pickle.load(b"fixed")',
        '    pickle.Unpickler(b"fixed").load()',
        '    pickle.loads(b"fixed")',
        '    marshal.load(b"fixed")',
        ''
    ].join('\n'));

    assert.deepEqual(result.findings.map(({ ruleId, line, cwe }) => [
        ruleId,
        line,
        cwe
    ]), [
        ['LUM-DES-001', 7, ['CWE-502']],
        ['LUM-DES-001', 8, ['CWE-502']],
        ['LUM-DES-001', 9, ['CWE-502']],
        ['LUM-DES-001', 10, ['CWE-502']],
        ['LUM-DES-001', 11, ['CWE-502']]
    ]);
    assert.equal(result.findings[1].taintTrace.source.expression, 'flask.request.files');
    assert.equal(result.parseStatus, 'complete');
});

test('isolates function-local taint and reports malformed or oversized input as partial', () => {
    const source = [
        'from flask import request',
        'def first():',
        '    raw = request.args.get("id")',
        'def second():',
        '    cursor.execute(raw)',
        ''
    ].join('\n');
    assert.deepEqual(analyzePythonSource(source).findings, []);

    const malformed = analyzePythonSource('def handler(:\n    pass\n');
    assert.equal(malformed.parseStatus, 'partial');
    assert.ok(malformed.errors.some((error) => error.code === 'PYTHON_SYNTAX_ERROR'));

    const oversized = analyzePythonSource('x = 1\n', { maxSourceBytes: 2 });
    assert.equal(oversized.parseStatus, 'failed');
    assert.ok(oversized.errors.some((error) => error.code === 'PYTHON_SOURCE_SIZE_EXCEEDED'));
});

test('kills taint on straight-line reassignment and marks branch merging as incomplete', () => {
    const reassigned = analyzePythonSource([
        'from flask import request',
        'def handler():',
        '    raw = request.args.get("id")',
        '    raw = "fixed"',
        '    cursor.execute(raw)',
        ''
    ].join('\n'));
    assert.deepEqual(reassigned.findings, []);
    assert.equal(reassigned.parseStatus, 'complete');

    const branched = analyzePythonSource([
        'from flask import request',
        'def handler():',
        '    raw = "fixed"',
        '    if enabled:',
        '        raw = request.args.get("id")',
        '    cursor.execute(raw)',
        ''
    ].join('\n'));
    assert.equal(branched.findings.length, 1);
    assert.equal(branched.findings[0].line, 6);
    assert.equal(branched.parseStatus, 'partial');
    assert.ok(branched.errors.some((error) => error.code === 'PYTHON_BRANCH_FLOW_APPROXIMATED'));

    const bothBranchesClearTaint = analyzePythonSource([
        'from flask import request',
        'def handler():',
        '    raw = request.args.get("id")',
        '    if enabled:',
        '        raw = "fixed-one"',
        '    else:',
        '        raw = "fixed-two"',
        '    cursor.execute(raw)',
        ''
    ].join('\n'));
    assert.deepEqual(bothBranchesClearTaint.findings, []);
    assert.equal(bothBranchesClearTaint.parseStatus, 'partial');

    const elifIntroducesTaint = analyzePythonSource([
        'from flask import request',
        'def handler():',
        '    raw = "fixed"',
        '    if first_condition:',
        '        raw = "first-fixed"',
        '    elif second_condition:',
        '        raw = request.args.get("id")',
        '    else:',
        '        raw = "last-fixed"',
        '    cursor.execute(raw)',
        ''
    ].join('\n'));
    assert.equal(elifIntroducesTaint.findings.length, 1);
    assert.equal(elifIntroducesTaint.findings[0].line, 10);
    assert.ok(elifIntroducesTaint.errors.some((error) =>
        error.code === 'PYTHON_BRANCH_FLOW_APPROXIMATED'
    ));

    const elifBranchesClearTaint = analyzePythonSource([
        'from flask import request',
        'def handler():',
        '    raw = request.args.get("id")',
        '    if first_condition:',
        '        raw = "first-fixed"',
        '    elif second_condition:',
        '        raw = "second-fixed"',
        '    else:',
        '        raw = "last-fixed"',
        '    cursor.execute(raw)',
        ''
    ].join('\n'));
    assert.deepEqual(elifBranchesClearTaint.findings, []);

    const oneBranchIntroducesTaint = analyzePythonSource([
        'from flask import request',
        'def handler():',
        '    if enabled:',
        '        raw = request.args.get("id")',
        '    else:',
        '        raw = "fixed"',
        '    cursor.execute(raw)',
        ''
    ].join('\n'));
    assert.equal(oneBranchIntroducesTaint.findings.length, 1);
    assert.equal(oneBranchIntroducesTaint.findings[0].line, 7);

    const oneBranchRetainsTaint = analyzePythonSource([
        'from flask import request',
        'def handler():',
        '    raw = request.args.get("id")',
        '    if enabled:',
        '        raw = "fixed"',
        '    cursor.execute(raw)',
        ''
    ].join('\n'));
    assert.equal(oneBranchRetainsTaint.findings.length, 1);
    assert.equal(oneBranchRetainsTaint.findings[0].line, 6);

    const reassignedAfterBranch = analyzePythonSource([
        'from flask import request',
        'def handler():',
        '    raw = request.args.get("id")',
        '    if enabled:',
        '        audit()',
        '    raw = "fixed"',
        '    cursor.execute(raw)',
        ''
    ].join('\n'));
    assert.deepEqual(reassignedAfterBranch.findings, []);
    assert.equal(reassignedAfterBranch.parseStatus, 'partial');
    assert.ok(reassignedAfterBranch.errors.some((error) =>
        error.code === 'PYTHON_BRANCH_FLOW_APPROXIMATED'
    ));
});

test('propagates Python for-loop iterable taint to supported targets with safe-negative coverage', () => {
    const source = [
        'from flask import request',
        'def direct_iterable():',
        '    for value in [request.args.get("direct")]:',
        '        cursor.execute(value)',
        'def aliased_iterable():',
        '    values = [request.args.get("aliased")]',
        '    for value in values:',
        '        cursor.execute(value)',
        'def safe_iterable():',
        '    for value in ["constant"]:',
        '        cursor.execute(value)',
        'def destructured_iterable():',
        '    for key, value in [("key", request.args.get("unpacked"))]:',
        '        cursor.execute(value)',
        'def safe_destructuring_sibling():',
        '    for key, value in [(request.args.get("key"), "constant")]:',
        '        cursor.execute(value)',
        'def unsupported_unpacking(pairs):',
        '    for key, value in pairs:',
        '        cursor.execute(value)',
        ''
    ].join('\n');
    const result = analyzePythonSource(source);

    assert.deepEqual(result.findings.map((finding) => finding.line), [4, 8, 14]);
    assert.ok(result.findings.every((finding) =>
        finding.taintTrace.source.expression === 'flask.request.args'
    ));
    assert.equal(result.parseStatus, 'partial');
    assert.ok(result.errors.some((error) =>
        error.code === 'PYTHON_LOOP_TARGET_FLOW_UNSUPPORTED'
    ));
});

test('prunes statically unreachable Python branches and applies always-executed assignments', () => {
    const unreachable = analyzePythonSource([
        'from flask import request',
        'def handler():',
        '    query = "fixed"',
        '    if False:',
        '        query = request.args.get("id")',
        '    cursor.execute(query)',
        ''
    ].join('\n'));
    assert.deepEqual(unreachable.findings, []);
    assert.equal(unreachable.parseStatus, 'complete');

    const alwaysExecuted = analyzePythonSource([
        'from flask import request',
        'def handler():',
        '    query = request.args.get("id")',
        '    if True:',
        '        query = "fixed"',
        '    cursor.execute(query)',
        ''
    ].join('\n'));
    assert.deepEqual(alwaysExecuted.findings, []);
    assert.equal(alwaysExecuted.parseStatus, 'complete');
});

test('merges assignment-only match cases without dropping possible taint', () => {
    const oneTaintedCase = analyzePythonSource([
        'from flask import request',
        'def handler(mode):',
        '    value = "fixed"',
        '    match mode:',
        '        case "unsafe":',
        '            value = request.args.get("id")',
        '        case _:',
        '            value = "safe"',
        '    cursor.execute("SELECT " + value)',
        ''
    ].join('\n'));
    assert.equal(oneTaintedCase.findings.length, 1);
    assert.equal(oneTaintedCase.findings[0].line, 9);
    assert.ok(oneTaintedCase.errors.some((error) =>
        error.code === 'PYTHON_BRANCH_FLOW_APPROXIMATED'
    ));

    const allCasesClear = analyzePythonSource([
        'from flask import request',
        'def handler(mode):',
        '    value = request.args.get("id")',
        '    match mode:',
        '        case "first":',
        '            value = "safe-one"',
        '        case _:',
        '            value = "safe-default"',
        '    cursor.execute(value)',
        ''
    ].join('\n'));
    assert.deepEqual(allCasesClear.findings, []);

    const nonExhaustiveCase = analyzePythonSource([
        'from flask import request',
        'def handler(mode):',
        '    value = request.args.get("id")',
        '    match mode:',
        '        case "safe":',
        '            value = "fixed"',
        '    cursor.execute(value)',
        ''
    ].join('\n'));
    assert.equal(nonExhaustiveCase.findings.length, 1);
    assert.equal(nonExhaustiveCase.findings[0].line, 7);
});

test('tracks direct tuple destructuring and marks stored collection unpacking incomplete', () => {
    const direct = analyzePythonSource([
        'from flask import request',
        'def handler():',
        '    safe, raw = ("fixed", request.args.get("id"))',
        '    cursor.execute(safe)',
        '    cursor.execute(raw)',
        '    safe_list, list_raw = ["fixed", request.args.get("id")]',
        '    cursor.execute(safe_list)',
        '    cursor.execute(list_raw)',
        ''
    ].join('\n'));
    assert.deepEqual(direct.findings.map((finding) => finding.line), [5, 8]);
    assert.equal(direct.parseStatus, 'complete');

    const stored = analyzePythonSource([
        'from flask import request',
        'def handler():',
        '    values = (request.args.get("id"), "fixed")',
        '    first, second = values',
        '    cursor.execute(second)',
        ''
    ].join('\n'));
    assert.equal(stored.findings.length, 1);
    assert.equal(stored.parseStatus, 'partial');
    assert.ok(stored.errors.some((error) =>
        error.code === 'PYTHON_COLLECTION_FLOW_UNSUPPORTED'
    ));
});

test('tracks literal dictionary fields through static subscripts and object aliases', () => {
    const result = analyzePythonSource([
        'from flask import request',
        'def handler():',
        '    payload = {"user": request.args.get("id"), "safe": "fixed"}',
        '    alias = payload',
        '    cursor.execute(payload[\'user\'])',
        '    cursor.execute(payload["safe"])',
        '    cursor.execute(alias["user"])',
        '    cursor.execute(alias["safe"])',
        '    key = request.args.get("key")',
        '    cursor.execute(payload[key])',
        ''
    ].join('\n'));

    assert.deepEqual(result.findings.map(({ ruleId, line }) => [ruleId, line]), [
        ['LUM-INJ-001', 5],
        ['LUM-INJ-001', 7],
        ['LUM-INJ-001', 10]
    ]);
    assert.equal(result.parseStatus, 'complete');
});

test('tracks literal tuple and list items through static indexes, aliases, and local returns', () => {
    const result = analyzePythonSource([
        'from flask import request',
        'def second(values):',
        '    return values[1]',
        'def handler(cursor):',
        '    values = ["fixed", request.args.get("id")]',
        '    alias = values',
        '    cursor.execute(alias[0])',
        '    cursor.execute(values[1])',
        '    cursor.execute(second(alias))',
        '    pair = ("safe", request.args.get("pair"))',
        '    cursor.execute(pair[0])',
        '    cursor.execute(pair[1])',
        '    index = request.args.get("index")',
        '    cursor.execute(values[index])',
        '    cursor.execute(values[-1])',
        ''
    ].join('\n'));

    assert.deepEqual(result.findings.map(({ ruleId, line }) => [ruleId, line]), [
        ['LUM-INJ-001', 8],
        ['LUM-INJ-001', 9],
        ['LUM-INJ-001', 12],
        ['LUM-INJ-001', 14],
        ['LUM-INJ-001', 15]
    ]);
    assert.equal(result.parseStatus, 'complete');

    const safeDynamicRead = analyzePythonSource([
        'from flask import request',
        'def handler():',
        '    values = ["fixed", "also-fixed"]',
        '    index = request.args.get("index")',
        '    cursor.execute(values[index])',
        ''
    ].join('\n'));
    assert.deepEqual(safeDynamicRead.findings, []);
});

test('summarizes return values from unguarded Python match cases', () => {
    const taintedCase = analyzePythonSource([
        'from flask import request',
        'def choose(values, mode):',
        '    match mode:',
        '        case "unsafe":',
        '            return values[1]',
        '        case _:',
        '            return "fixed"',
        'def handler():',
        '    values = ["fixed", request.args.get("id")]',
        '    cursor.execute(choose(values, "unsafe"))',
        ''
    ].join('\n'));
    assert.deepEqual(taintedCase.findings.map(({ line }) => line), [10]);

    const cleanCase = analyzePythonSource([
        'from flask import request',
        'def choose(values, mode):',
        '    match mode:',
        '        case "safe":',
        '            return values[1]',
        '        case _:',
        '            return "fixed"',
        'def handler():',
        '    values = [request.args.get("id"), "fixed"]',
        '    cursor.execute(choose(values, "safe"))',
        ''
    ].join('\n'));
    assert.deepEqual(cleanCase.findings, []);
});

test('preserves Python dictionary fields through local helper parameters and clears reassigned fields', () => {
    const result = analyzePythonSource([
        'from flask import request',
        'def execute_payload(cursor, payload):',
        '    cursor.execute(payload["user"])',
        'def handler(cursor):',
        '    payload = {"user": request.args.get("id"), "safe": "fixed"}',
        '    execute_payload(cursor, payload)',
        '    payload = {"user": "fixed"}',
        '    cursor.execute(payload["user"])',
        ''
    ].join('\n'));

    assert.deepEqual(result.findings.map(({ ruleId, line }) => [ruleId, line]), [
        ['LUM-INJ-001', 3]
    ]);
    assert.equal(result.parseStatus, 'complete');
});

test('propagates taint through a local helper returning a dictionary field', () => {
    const result = analyzePythonSource([
        'from flask import request',
        'def username(payload):',
        '    user = payload["user"]',
        '    return user',
        'def handler(cursor):',
        '    payload = {"user": request.args.get("id"), "safe": "fixed"}',
        '    cursor.execute(username(payload))',
        ''
    ].join('\n'));

    assert.deepEqual(result.findings.map(({ ruleId, line }) => [ruleId, line]), [
        ['LUM-INJ-001', 7]
    ]);
    assert.equal(result.parseStatus, 'complete');
});

test('tracks reassignment of Python dictionary fields using normalized static keys', () => {
    const result = analyzePythonSource([
        'from flask import request',
        'def handler(cursor):',
        '    payload = {"user": "fixed", "safe": "fixed"}',
        '    payload[\'user\'] = request.args.get("id")',
        '    cursor.execute(payload["user"])',
        '    payload["safe"] = request.args.get("name")',
        '    cursor.execute(payload[\'safe\'])',
        '    payload["user"] = "reset"',
        '    cursor.execute(payload["user"])',
        ''
    ].join('\n'));

    assert.deepEqual(result.findings.map(({ ruleId, line }) => [ruleId, line]), [
        ['LUM-INJ-001', 5],
        ['LUM-INJ-001', 7]
    ]);
    assert.equal(result.parseStatus, 'complete');
});

test('tracks tainted dynamic dictionary writes conservatively and reports incomplete analysis', () => {
    const result = analyzePythonSource([
        'from flask import request',
        'def handler(cursor):',
        '    payload = {}',
        '    key = request.args.get("key")',
        '    payload[key] = request.args.get("value")',
        '    cursor.execute(payload["username"])',
        ''
    ].join('\n'));

    assert.deepEqual(result.findings.map(({ ruleId, line }) => [ruleId, line]), [
        ['LUM-INJ-001', 6]
    ]);
    assert.equal(result.parseStatus, 'partial');
    assert.ok(result.errors.some((error) =>
        error.code === 'PYTHON_DYNAMIC_PROPERTY_WRITE_UNSUPPORTED'
    ));

    const safeWrite = analyzePythonSource([
        'def handler(cursor, payload, key):',
        '    payload[key] = "fixed"',
        '    cursor.execute(payload["username"])',
        ''
    ].join('\n'));
    assert.equal(safeWrite.findings.length, 0);
    assert.equal(safeWrite.parseStatus, 'partial');
    assert.ok(safeWrite.errors.some((error) =>
        error.code === 'PYTHON_DYNAMIC_PROPERTY_WRITE_UNSUPPORTED'
    ));
});

test('merges conditional Python dictionary-field assignments without dropping taint', () => {
    const result = analyzePythonSource([
        'from flask import request',
        'def handler(cursor, use_input):',
        '    payload = {"user": "fixed"}',
        '    if use_input:',
        '        payload["user"] = request.args.get("id")',
        '    else:',
        '        payload["user"] = "safe"',
        '    cursor.execute(payload["user"])',
        ''
    ].join('\n'));

    assert.deepEqual(result.findings.map(({ ruleId, line }) => [ruleId, line]), [
        ['LUM-INJ-001', 8]
    ]);
    assert.equal(result.parseStatus, 'partial');
    assert.ok(result.errors.some((error) =>
        error.code === 'PYTHON_BRANCH_FLOW_APPROXIMATED'
    ));
});

test('propagates Python dictionary mutations from local helpers back to callers', () => {
    const taintedUpdate = analyzePythonSource([
        'from flask import request',
        'def set_user(payload):',
        '    payload["user"] = request.args.get("id")',
        'def handler(cursor):',
        '    payload = {"user": "fixed"}',
        '    set_user(payload)',
        '    cursor.execute(payload["user"])',
        ''
    ].join('\n'));
    assert.deepEqual(taintedUpdate.findings.map(({ ruleId, line }) => [ruleId, line]), [
        ['LUM-INJ-001', 7]
    ]);

    const cleanUpdate = analyzePythonSource([
        'from flask import request',
        'def clear_user(payload):',
        '    payload["user"] = "fixed"',
        'def handler(cursor):',
        '    payload = {"user": request.args.get("id")}',
        '    clear_user(payload)',
        '    cursor.execute(payload["user"])',
        ''
    ].join('\n'));
    assert.equal(cleanUpdate.findings.length, 0);
    assert.equal(cleanUpdate.parseStatus, 'complete');
});

test('reports incomplete coverage when tainted arguments cross an unanalyzed function boundary', () => {
    const result = analyzePythonSource([
        'from flask import request',
        'def handler():',
        '    raw = request.args.get("id")',
        '    transform(raw)',
        ''
    ].join('\n'));
    assert.equal(result.parseStatus, 'partial');
    assert.ok(result.errors.some((error) =>
        error.code === 'PYTHON_INTERPROCEDURAL_FLOW_UNSUPPORTED'
    ));
});

test('tracks tainted values through simple local function returns', () => {
    const result = analyzePythonSource([
        'from flask import request',
        'def identity(ignored, value):',
        '    local_value = value',
        '    return local_value',
        'def handler():',
        '    raw = request.args.get("id")',
        '    query = identity(ignored="fixed", value=raw)',
        '    cursor.execute(query)',
        ''
    ].join('\n'));

    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0].line, 8);
    assert.ok(result.findings[0].taintTrace.steps.some((step) =>
        step.kind === 'function_return' && step.from === 'identity'
    ));
    assert.equal(result.parseStatus, 'complete');
});

test('propagates taint through resolved cross-file Python function returns', () => {
    const result = analyzePythonProject({
        'providers.py': [
            'def identity(value):',
            '    return value',
            'def constant(value):',
            '    return "/fixed/path"',
            ''
        ].join('\n'),
        'routes.py': [
            'from providers import identity as pass_through, constant',
            'from flask import request',
            'def handler():',
            '    raw = pass_through(request.args.get("path"))',
            '    open(raw)',
            '    open(constant(request.args.get("path")))',
            ''
        ].join('\n')
    });

    assert.deepEqual(result.findings.map(({ filePath, ruleId, line }) => ({
        filePath,
        ruleId,
        line
    })), [{
        filePath: 'routes.py',
        ruleId: 'LUM-PTH-001',
        line: 5
    }]);
    const crossFileStep = result.findings[0].taintTrace.steps.find((step) =>
        step.kind === 'cross_file_function_return'
    );
    assert.deepEqual(crossFileStep, {
        kind: 'cross_file_function_return',
        from: 'providers.identity',
        to: 'call result',
        line: 4,
        fromModule: 'providers',
        toModule: 'routes'
    });
});

test('preserves tainted dictionary-property returns across Python modules', () => {
    const result = analyzePythonProject({
        'providers.py': [
            'def value_for(payload):',
            '    return payload["path"]',
            ''
        ].join('\n'),
        'routes.py': [
            'from providers import value_for',
            'from flask import request',
            'def handler():',
            '    payload = {"path": request.args.get("path")}',
            '    open(value_for(payload))',
            ''
        ].join('\n')
    });

    assert.deepEqual(result.findings.map(({ filePath, ruleId, line }) => ({
        filePath,
        ruleId,
        line
    })), [{
        filePath: 'routes.py',
        ruleId: 'LUM-PTH-001',
        line: 5
    }]);
    assert.ok(result.findings[0].taintTrace.steps.some((step) =>
        step.kind === 'cross_file_function_return' &&
        step.from === 'providers.value_for'
    ));
});

test('preserves tainted sequence-item returns across Python modules', () => {
    const result = analyzePythonProject({
        'providers.py': [
            'def second(values, mode):',
            '    match mode:',
            '        case "tainted":',
            '            return values[1]',
            '        case _:',
            '            return "fixed"',
            ''
        ].join('\n'),
        'routes.py': [
            'from providers import second',
            'from flask import request',
            'def handler():',
            '    values = ["fixed", request.args.get("path")]',
            '    open(second(values, "tainted"))',
            ''
        ].join('\n')
    });

    assert.deepEqual(result.findings.map(({ filePath, ruleId, line }) => ({
        filePath,
        ruleId,
        line
    })), [{
        filePath: 'routes.py',
        ruleId: 'LUM-PTH-001',
        line: 5
    }]);
    assert.ok(result.findings[0].taintTrace.steps.some((step) =>
        step.kind === 'cross_file_function_return' &&
        step.from === 'providers.second'
    ));
});

test('resolves simple relative Python project imports and marks ambiguous imports incomplete', () => {
    const relative = analyzePythonProject({
        'pkg/providers.py': 'def identity(value):\n    return value\n',
        'pkg/routes.py': [
            'from .providers import identity',
            'from flask import request',
            'def handler():',
            '    raw = identity(request.args.get("path"))',
            '    open(raw)',
            ''
        ].join('\n')
    });
    const parentRelative = analyzePythonProject({
        'pkg/providers.py': 'def identity(value):\n    return value\n',
        'pkg/api/routes.py': [
            'from ..providers import identity',
            'from flask import request',
            'def handler():',
            '    raw = identity(request.args.get("path"))',
            '    open(raw)',
            ''
        ].join('\n')
    });
    const packageInitializer = analyzePythonProject({
        'pkg/providers.py': 'def identity(value):\n    return value\n',
        'pkg/__init__.py': [
            'from .providers import identity',
            'from flask import request',
            'def handler():',
            '    raw = identity(request.args.get("path"))',
            '    open(raw)',
            ''
        ].join('\n')
    });
    const ambiguous = analyzePythonProject({
        'a/providers.py': 'def identity(value):\n    return value\n',
        'b/providers.py': 'def identity(value):\n    return value\n',
        'routes.py': [
            'from providers import identity',
            'from flask import request',
            'def handler():',
            '    raw = identity(request.args.get("path"))',
            '    open(raw)',
            ''
        ].join('\n')
    });

    assert.deepEqual(relative.limitations, []);
    assert.deepEqual(relative.findings.map(({ filePath, ruleId, line }) => ({
        filePath,
        ruleId,
        line
    })), [{
        filePath: 'pkg/routes.py',
        ruleId: 'LUM-PTH-001',
        line: 5
    }]);
    assert.deepEqual(parentRelative.limitations, []);
    assert.deepEqual(parentRelative.findings.map(({ filePath, line }) => ({
        filePath,
        line
    })), [{
        filePath: 'pkg/api/routes.py',
        line: 5
    }]);
    assert.deepEqual(packageInitializer.limitations, []);
    assert.deepEqual(packageInitializer.findings.map(({ filePath, line }) => ({
        filePath,
        line
    })), [{
        filePath: 'pkg/__init__.py',
        line: 5
    }]);
    assert.ok(ambiguous.limitations.includes('python_cross_file_import_ambiguous'));
    assert.deepEqual(ambiguous.findings, []);
});

test('bounds Python project analysis by module count and reports the limitation', () => {
    const modules = new Map(Array.from({ length: 501 }, (_, index) => [
        `module-${index}.py`,
        `value = ${index}\n`
    ]));
    const result = analyzePythonProject(modules);

    assert.ok(result.limitations.includes('python_cross_file_module_limit_exceeded'));
    assert.deepEqual(result.findings, []);
});

test('merges conditional local function returns without losing taint or flagging constant returns', () => {
    const taintedBranch = analyzePythonSource([
        'from flask import request',
        'def maybe_identity(value, enabled):',
        '    if enabled:',
        '        return value',
        '    else:',
        '        return "fixed"',
        'def handler():',
        '    raw = request.args.get("id")',
        '    cursor.execute(maybe_identity(raw, enabled=True))',
        ''
    ].join('\n'));

    assert.equal(taintedBranch.findings.length, 1);
    assert.equal(taintedBranch.findings[0].line, 9);
    assert.ok(taintedBranch.findings[0].taintTrace.steps.some((step) =>
        step.kind === 'function_return' && step.from === 'maybe_identity'
    ));
    assert.equal(taintedBranch.parseStatus, 'partial');
    assert.ok(taintedBranch.errors.some((error) =>
        error.code === 'PYTHON_BRANCH_FLOW_APPROXIMATED'
    ));

    const constantBranches = analyzePythonSource([
        'from flask import request',
        'def always_constant(value, enabled):',
        '    if enabled:',
        '        return "first fixed value"',
        '    else:',
        '        return "second fixed value"',
        'def handler():',
        '    raw = request.args.get("id")',
        '    cursor.execute(always_constant(raw, enabled=True))',
        ''
    ].join('\n'));

    assert.deepEqual(constantBranches.findings, []);
    assert.equal(constantBranches.parseStatus, 'partial');

    const unreachableTaintedReturn = analyzePythonSource([
        'from flask import request',
        'def always_constant(value):',
        '    if False:',
        '        return value',
        '    return "fixed"',
        'def handler():',
        '    raw = request.args.get("id")',
        '    cursor.execute(always_constant(raw))',
        ''
    ].join('\n'));

    assert.deepEqual(unreachableTaintedReturn.findings, []);
    assert.equal(unreachableTaintedReturn.parseStatus, 'complete');
});

test('propagates tainted arguments into local function sinks', () => {
    const result = analyzePythonSource([
        'from flask import request',
        'def execute_query(value):',
        '    cursor.execute(value)',
        'def handler():',
        '    raw = request.args.get("id")',
        '    execute_query(raw)',
        ''
    ].join('\n'));

    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0].line, 3);
    assert.ok(result.findings[0].taintTrace.steps.some((step) =>
        step.kind === 'function_argument' && step.from === 'execute_query'
    ));
    assert.equal(result.parseStatus, 'complete');
});

test('propagates taint through named arguments and chained local helpers', () => {
    const result = analyzePythonSource([
        'from flask import request',
        'def execute_query(value):',
        '    cursor.execute(value)',
        'def delegate(payload):',
        '    execute_query(payload)',
        'def handler():',
        '    raw = request.args.get("id")',
        '    delegate(payload=raw)',
        ''
    ].join('\n'));

    assert.equal(result.findings.length, 1);
    assert.deepEqual(
        result.findings[0].taintTrace.steps
            .filter((step) => step.kind === 'function_argument')
            .map((step) => step.from),
        ['delegate', 'execute_query']
    );
    assert.equal(result.parseStatus, 'complete');
});

test('bounds recursive Python helper propagation and reports incomplete analysis', () => {
    const result = analyzePythonSource([
        'from flask import request',
        'def recurse(value):',
        '    return recurse(value)',
        'def handler():',
        '    raw = request.args.get("id")',
        '    recurse(raw)',
        ''
    ].join('\n'));

    assert.equal(result.findings.length, 0);
    assert.equal(result.parseStatus, 'partial');
    assert.ok(result.errors.some((error) =>
        error.code === 'PYTHON_INTERPROCEDURAL_LIMIT_EXCEEDED'
    ));
});

test('reports imported Python MD5 and SHA-1 calls but excludes SHA-256 and explicit non-security MD5', () => {
    const result = analyzePythonSource([
        'import hashlib as hashes',
        'from hashlib import sha1 as legacy_sha1',
        'from hashlib import new as make_hash',
        'hashes.md5(b"value")',
        'legacy_sha1(b"value")',
        'make_hash("md5", b"value")',
        'make_hash("sha256", b"value")',
        'make_hash("md5", b"value", usedforsecurity=False)',
        'hashlib.sha256(b"value")',
        'hashlib.md5(b"value", usedforsecurity=False)',
        'class LocalHash:',
        '    def md5(self, value):',
        '        return value',
        'LocalHash().md5(b"value")',
        'def shadowed_hashlib():',
        '    hashes = LocalHash()',
        '    hashes.md5(b"value")',
        ''
    ].join('\n'));

    assert.deepEqual(result.findings.map((finding) => [
        finding.line,
        finding.ruleId,
        finding.evidence,
        finding.cwe
    ]), [
          [4, 'LUM-CRYPTO-001', 'hashlib.md5() invocation', ['CWE-328']],
          [5, 'LUM-CRYPTO-001', 'hashlib.sha1() invocation', ['CWE-328']],
          [6, 'LUM-CRYPTO-001', 'hashlib.md5() invocation', ['CWE-328']]
    ]);
    assert.ok(result.findings.every((finding) =>
        finding.sourceSpan.start < finding.sourceSpan.end &&
        finding.origin === 'python_ast_analysis'
    ));
});

test('reports selected legacy PyCryptodome ciphers and AES ECB but excludes safe or shadowed calls', () => {
    const result = analyzePythonSource([
        'from Crypto.Cipher import DES as LegacyDES, ARC4, AES',
        'from Cryptodome.Cipher import ARC2 as LegacyRC2, Blowfish',
        'LegacyDES.new(b"key", LegacyDES.MODE_ECB)',
        'ARC4.new(b"key")',
        'LegacyRC2.new(b"key")',
        'Blowfish.new(b"key")',
        'AES.new(b"key", AES.MODE_ECB)',
        'AES.new(b"key", AES.MODE_CBC)',
        'def local_cipher(ARC4):',
        '    ARC4.new(b"key")',
        ''
    ].join('\n'));

    assert.deepEqual(result.findings.map(({ ruleId, line }) => ({ ruleId, line })), [
        { ruleId: 'LUM-CRYPTO-002', line: 3 },
        { ruleId: 'LUM-CRYPTO-002', line: 4 },
        { ruleId: 'LUM-CRYPTO-002', line: 5 },
        { ruleId: 'LUM-CRYPTO-002', line: 6 },
        { ruleId: 'LUM-CRYPTO-003', line: 7 }
    ]);
    assert.ok(result.findings.every((finding) =>
        finding.category === 'weak_cryptography' &&
        finding.confidence === 'Medium' &&
        finding.sourceSpan.end > finding.sourceSpan.start
    ));
});

test('does not propagate arguments through a local function that returns a constant', () => {
    const result = analyzePythonSource([
        'from flask import request',
        'def constant(value):',
        '    local_value = "fixed"',
        '    return local_value',
        'def handler():',
        '    raw = request.args.get("id")',
        '    cursor.execute(constant(raw))',
        ''
    ].join('\n'));

    assert.deepEqual(result.findings, []);
    assert.equal(result.parseStatus, 'complete');
});

test('does not summarize decorated functions or class methods as module-local helpers', () => {
    const result = analyzePythonSource([
        'from flask import request',
        '@possibly_changes_return',
        'def decorated(value):',
        '    return "fixed"',
        'class Helpers:',
        '    def method(value):',
        '        return "fixed"',
        'def handler():',
        '    raw = request.args.get("id")',
        '    cursor.execute(decorated(raw))',
        '    cursor.execute(method(raw))',
        ''
    ].join('\n'));

    assert.equal(result.findings.length, 2);
    assert.equal(result.parseStatus, 'partial');
    assert.ok(result.errors.some((error) =>
        error.code === 'PYTHON_INTERPROCEDURAL_FLOW_UNSUPPORTED'
    ));
});

test('reports incomplete coverage for tainted class fields shared across methods', () => {
    const result = analyzePythonSource([
        'from flask import request',
        'class Handler:',
        '    def __init__(self):',
        '        self.query = request.args.get("query")',
        '    def run(self):',
        '        cursor.execute(self.query)',
        ''
    ].join('\n'));
    assert.deepEqual(result.findings, []);
    assert.equal(result.parseStatus, 'partial');
    assert.ok(result.errors.some((error) =>
        error.code === 'PYTHON_CLASS_FIELD_FLOW_UNSUPPORTED'
    ));
});

test('propagates same-instance field mutations through local class helpers', () => {
    const vulnerable = analyzePythonSource([
        'from flask import request',
        'class Handler:',
        '    def set_query(self, value):',
        '        self.query = value',
        '    def run(self):',
        '        raw = request.args.get("query")',
        '        self.set_query(raw)',
        '        cursor.execute(self.query)',
        ''
    ].join('\n'));

    assert.equal(vulnerable.findings.length, 1);
    assert.equal(vulnerable.findings[0].line, 8);
    assert.ok(vulnerable.findings[0].taintTrace.steps.some((step) =>
        step.kind === 'function_property_mutation' &&
        step.from === 'Handler.set_query.self.query'
    ));
    assert.equal(vulnerable.parseStatus, 'partial');
    assert.ok(vulnerable.errors.some((error) =>
        error.code === 'PYTHON_CLASS_FIELD_FLOW_UNSUPPORTED'
    ));

    const safe = analyzePythonSource([
        'from flask import request',
        'class Handler:',
        '    def set_query(self, value):',
        '        self.query = value',
        '    def run(self):',
        '        self.set_query(request.args.get("query"))',
        '        self.set_query("fixed query")',
        '        cursor.execute(self.query)',
        ''
    ].join('\n'));
    assert.deepEqual(safe.findings, []);
});

test('propagates tainted class-field returns through same-instance getters', () => {
    const vulnerable = analyzePythonSource([
        'from flask import request',
        'class Handler:',
        '    def get_query(self):',
        '        return self.query',
        '    def run(self):',
        '        self.query = request.args.get("query")',
        '        query = self.get_query()',
        '        cursor.execute(query)',
        ''
    ].join('\n'));

    assert.equal(vulnerable.findings.length, 1);
    assert.equal(vulnerable.findings[0].line, 8);
    assert.ok(vulnerable.findings[0].taintTrace.steps.some((step) =>
        step.kind === 'function_return' &&
        step.from === 'Handler.get_query'
    ));
    assert.equal(vulnerable.parseStatus, 'partial');
    assert.ok(vulnerable.errors.some((error) =>
        error.code === 'PYTHON_CLASS_FIELD_FLOW_UNSUPPORTED'
    ));

    const safe = analyzePythonSource([
        'from flask import request',
        'class Handler:',
        '    def get_query(self):',
        '        return self.query',
        '    def run(self):',
        '        self.query = request.args.get("query")',
        '        self.query = "fixed query"',
        '        query = self.get_query()',
        '        cursor.execute(query)',
        ''
    ].join('\n'));
    assert.deepEqual(safe.findings, []);
});

test('P2.3/P2.4 Flask route parameter converters and before_request flask.g state', () => {
    const vulnerable = analyzePythonSource([
        'from flask import Flask, request, g',
        'app = Flask(__name__)',
        '',
        '@app.before_request',
        'def load_user():',
        '    g.username = request.args.get("user")',
        '',
        '@app.route("/profile/<string:slug>")',
        'def profile(slug):',
        '    cursor.execute(f"SELECT * FROM profiles WHERE user = \'{g.username}\' AND slug = \'{slug}\'")',
        ''
    ].join('\n'));
    assert.equal(vulnerable.findings.length, 1);
    assert.equal(vulnerable.findings[0].ruleId, 'LUM-INJ-001');

    const safeIntConverter = analyzePythonSource([
        'from flask import Flask',
        'app = Flask(__name__)',
        '@app.route("/items/<int:item_id>")',
        'def show_item(item_id):',
        '    cursor.execute(f"SELECT * FROM items WHERE id = {item_id}")',
        ''
    ].join('\n'));
    assert.deepEqual(safeIntConverter.findings, []);
});

test('P2.3 Django decorated views, CBV View, raw ORM sink vs safe parameterized filter', () => {
    const vulnerable = analyzePythonSource([
        'from django.views.decorators.http import require_GET',
        'from django.views import View',
        '',
        '@require_GET',
        'def search_view(req):',
        '    term = req.GET.get("q")',
        '    return list(Item.objects.raw(f"SELECT * FROM items WHERE name = \'{term}\'"))',
        '',
        'class ItemView(View):',
        '    def post(self, request):',
        '        cond = request.POST.get("cond")',
        '        return list(Item.objects.extra(where=[f"code = \'{cond}\'"]))',
        ''
    ].join('\n'));
    assert.equal(vulnerable.findings.length, 2);
    assert.ok(vulnerable.findings.every((f) => f.ruleId === 'LUM-INJ-001'));

    const safe = analyzePythonSource([
        'from django.views.decorators.http import require_GET',
        '@require_GET',
        'def safe_view(req):',
        '    term = req.GET.get("q")',
        '    cursor.execute("SELECT * FROM items WHERE name = %s", [term])',
        '    return Item.objects.filter(name=term)',
        ''
    ].join('\n'));
    assert.deepEqual(safe.findings, []);
});

test('P2.4/P2.5 Python context-sensitive sanitizers, unquote bypass, and early-return validation guards', () => {
    const vulnerable = analyzePythonSource([
        'import html',
        'import shlex',
        'import urllib.parse',
        'from flask import Flask, request',
        'def handle(req=None):',
        '    raw = request.args.get("v")',
        '    escaped_html = html.escape(raw)',
        '    cursor.execute(f"SELECT * FROM t WHERE v = \'{escaped_html}\'")',
        '    decoded = urllib.parse.unquote(escaped_html)',
        '    return DjangoResponse(decoded)',
        ''
    ].join('\n'));
    assert.equal(vulnerable.findings.some((f) => f.ruleId === 'LUM-INJ-001'), true);

    const safe = analyzePythonSource([
        'import os',
        'import shlex',
        'from flask import request',
        'BASE = "/srv/uploads"',
        'ALLOWED = {"fast", "slow"}',
        'def safe_ops():',
        '    val = request.args.get("v")',
        '    mode = request.args.get("mode")',
        '    if not val.isdigit():',
        '        return "bad"',
        '    cursor.execute(f"SELECT * FROM t WHERE id = {val}")',
        '    if mode not in ALLOWED:',
        '        raise ValueError("bad mode")',
        '    os.system(f"echo {mode}")',
        '    target = os.path.abspath(os.path.join(BASE, request.args.get("f")))',
        '    if os.path.commonpath([BASE, target]) != BASE:',
        '        return "bad path"',
        '    return open(target, "r")',
        ''
    ].join('\n'));
    assert.deepEqual(safe.findings, []);
});
