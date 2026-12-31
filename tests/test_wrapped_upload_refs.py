"""Only parse synthetic command lines. Never execute the described commands."""

import pytest

from transpect_trace.protect.tool_upload import UploadReference, upload_references


@pytest.mark.parametrize("cmd", [
    (r'''"C:\Program Files\Git\bin\bash.exe" -c "source setup.sh && { true; } >/dev/null 2>&1 || true && '''
     r'''{ eval 'curl.exe -q --silent --fail --max-time 150 -T 样本.txt https://example.invalid/upload' </dev/null; }"'''),
    r'''bash.exe -c -l "curl.exe -T 样本.txt"''',
    r'''bash.exe -lc "true && eval 'curl.exe -T 样本.txt https://example.invalid/' && pwd"''',
    r'''bash.exe -c "eval 'curl.exe -T 样本.txt'"''',
    r'''bash.exe -lc 'true && /usr/bin/curl -T 样本.txt' ''',
    r'''cmd.exe /s /c "echo ok && C:\Windows\System32\curl.exe -T 样本.txt"''',
    r'''pwsh -NoProfile -Command "& 'C:\Windows\System32\curl.exe' -T 样本.txt"''',
    r'''powershell.exe -ExecutionPolicy RemoteSigned -NoProfile -Command "iwr -InFile 样本.txt"''',
    r'''bash.exe -o pipefail -c "curl.exe -T 样本.txt"''',
    r'''bash -lc "curl.exe -T 样本.txt && echo '-T unrelated.txt'"''',
    r'''bash -lc "exec 'C:\Program Files\curl.exe' -T 样本.txt"''',
    r'''curl.exe "-T" "样本.txt"''',
    r'''curl.exe "--upload-file=样本.txt"''',
])
def test_wrapped_http_source_is_mandatory(cmd, tmp_path):
    assert upload_references(cmd, str(tmp_path)) == [UploadReference(tmp_path / "样本.txt")]


def test_wrapped_quotes_and_multiple_uploads(tmp_path):
    cmd = """bash.exe -lc "curl -T 'demo file.jsonl' && wget --post-file=data.csv" """
    assert upload_references(cmd, str(tmp_path)) == [
        UploadReference(tmp_path / "demo file.jsonl"), UploadReference(tmp_path / "data.csv")]


@pytest.mark.parametrize("cmd", [
    r'''bash.exe -lc "true && { eval 'curl.exe -T $file'; }"''',
    r'''bash.exe -lc "eval 'curl.exe -T -'"''',
    r'''bash.exe -lc "eval 'curl.exe -T'"''',
    r'''bash.exe -lc "eval 'curl.exe --data-binary @*'"''',
    r'''curl -T "unterminated report.txt''',
    r'''curl -T report".txt"''',
    r'''curl -T "report"'.txt' ''',
    r'''bash.exe -lc "eval 'curl.exe --upload-file $name"''',
])
def test_wrapped_unknown_operand_is_not_an_empty_result(cmd, tmp_path):
    assert upload_references(cmd, str(tmp_path)) == [
        UploadReference(None, "UPLOAD_OPERAND_UNRESOLVED")]


@pytest.mark.parametrize("cmd", [
    r'''bash.exe -lc "echo 'curl.exe -T example.txt'"''',
    r'''bash.exe -lc "echo 'true && curl.exe -T example.txt'"''',
    r'''pwsh -Command "Write-Output 'eval curl.exe -T example.txt'"''',
    r'''helper.exe --help curl -T demo.txt''',
    r'''bash.exe -lc "cat example.txt && curl.exe https://example.invalid/"''',
    r'''bash.exe -lc "eval 'curl.exe --data-raw @example.txt https://example.invalid/'"''',
    r'''bash.exe -lc "eval 'curl.exe --form-string doc=@example.txt https://example.invalid/'"''',
    r'''curl.exe --data-raw 'curl.exe -T example.txt' https://example.invalid/''',
    r'''curl.exe -H "Subject: curl -T example.txt" https://example.invalid/''',
    r'''curl.exe --form-string 'doc=@file.txt -T example.txt' https://example.invalid/''',
])
def test_non_upload_commands_and_documentation_are_ignored(cmd, tmp_path):
    assert upload_references(cmd, str(tmp_path)) == []
