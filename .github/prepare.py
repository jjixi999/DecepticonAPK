import pathlib, shutil, subprocess
P = pathlib.Path
if P('DecepticonAPK.zip').exists():
    subprocess.run(['unzip', '-qo', 'DecepticonAPK.zip'], check=True)
    shutil.copytree('DecepticonAPK', '.', dirs_exist_ok=True)
    shutil.rmtree('DecepticonAPK')
    P('DecepticonAPK.zip').unlink()
    credit = 'Decepticon APK Analysis\u2122 \u00a9 2026 Shan Yamiguchi. All rights reserved.'
    by = 'Created with Claude. Design by ChatGPT.'
    for f in [*P('app').rglob('*.kt'), *P('.').glob('*.kts'), P('app/build.gradle.kts')]:
        f.write_text(f'// {credit}\n// {by}\n' + f.read_text())
    main = P('app/src/main/java/com/decepticon/apk/MainActivity.kt')
    s = main.read_text().rstrip()
    end = '    }\n}'
    assert s.endswith(end)
    item = f'        item {{ Text("{credit}\\n{by}", fontSize = 12.sp, color = Color.Gray) }}\n'
    main.write_text(s[:-len(end)] + item + end + '\n')
    g = P('app/build.gradle.kts')
    g.write_text(g.read_text().replace('versionCode = 1; versionName = "1.0"', 'versionCode = 2; versionName = "1.1"'))
    P('NOTICE').write_text(credit + '\n' + by + '\n')
    r = P('README.md')
    t = r.read_text().replace('Source written, NOT compiled or tested. No APK is included.', 'Builds with GitHub Actions. Not yet tested on a device. Download the APK from Releases.')
    r.write_text(t + '\n## Credits\n' + credit + '  \n' + by + '\n')
    P('.gitignore').write_text('.gradle/\nbuild/\n*.apk\nlocal.properties\n')
