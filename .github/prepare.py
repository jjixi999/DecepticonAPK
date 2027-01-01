import pathlib
main = pathlib.Path('app/src/main/java/com/decepticon/apk/MainActivity.kt')
s = main.read_text()
if 'SafetyCheck(report)' not in s:
    anchor = '        items(report.sections)'
    assert anchor in s
    main.write_text(s.replace(anchor, '        item { SafetyCheck(report) }\n' + anchor))
    g = pathlib.Path('app/build.gradle.kts')
    g.write_text(g.read_text().replace('versionCode = 2', 'versionCode = 3'))
