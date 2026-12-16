import hashlib,tarfile,sys
# Ignore APK installation timestamps but cover paths, modes, links and contents.
with tarfile.open(sys.argv[1]) as archive:
    h=hashlib.sha256()
    for entry in sorted(archive,key=lambda x:x.name):
        assert entry.isfile() or entry.issym()
        h.update(repr((entry.name,entry.mode,entry.linkname,entry.size)).encode())
        if entry.isfile():h.update(archive.extractfile(entry).read())
    print(h.hexdigest())
