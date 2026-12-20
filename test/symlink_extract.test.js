"use strict";

const { expect } = require("chai");
const Zip = require("../adm-zip");
const Utils = require("../util/utils");
const pth = require("path");
const fs = require("fs");
const rimraf = require("rimraf");

// Regression tests for CVE-2026-76845 (symlink attack):
// sanitize() only proves that the textual extraction path stays under the
// target folder. When a symlink already exists inside the target folder (planted
// in a shared folder, or left behind by an earlier extraction), adm-zip followed
// it and wrote files / created folders outside of the target folder. Extraction
// must refuse to write through any symlink that sits below the target folder.

const isWin = process.platform === "win32";
// directory junctions need no special privilege on Windows; the type is ignored elsewhere
const DIR_LINK = isWin ? "junction" : "dir";

describe("adm-zip symlink extraction - CVE-2026-76845", function () {
    const base = pth.resolve(pth.join("test", "xxx_symlink"));
    const root = pth.join(base, "root");
    const outside = pth.join(base, "outside");

    // create a symlink, skipping the test when the platform does not allow it
    // (e.g. file symlinks on Windows without the symlink privilege)
    function link(ctx, target, path, type) {
        try {
            fs.symlinkSync(target, path, type);
        } catch (e) {
            if (e && (e.code === "EPERM" || e.code === "EACCES" || e.code === "ENOSYS" || e.code === "ENOTSUP")) {
                ctx.skip();
            }
            throw e;
        }
    }

    // <root>/evil -> <outside>
    function linkEvilFolder(ctx) {
        link(ctx, outside, pth.join(root, "evil"), DIR_LINK);
    }

    function archive(entries) {
        const zip = new Zip();
        entries.forEach(function (e) {
            zip.addFile(e.name, e.content === undefined ? null : Buffer.from(e.content));
        });
        // round-trip through a buffer, as if the archive came from an attacker
        return new Zip(zip.toBuffer());
    }

    function outsideContent() {
        return fs.readdirSync(outside).sort();
    }

    beforeEach(function () {
        rimraf.sync(base);
        fs.mkdirSync(root, { recursive: true });
        fs.mkdirSync(outside, { recursive: true });
    });

    afterEach(function () {
        rimraf.sync(base);
    });

    describe(".extractAllTo()", function () {
        it("refuses to write a file through a symlinked folder inside the target", function () {
            linkEvilFolder(this);
            const zip = archive([{ name: "evil/pwned.txt", content: "pwned" }]);

            expect(() => zip.extractAllTo(root, true)).to.throw(/file in the way/);
            expect(outsideContent()).to.deep.equal([]);
        });

        it("refuses to create a folder through a symlinked folder inside the target", function () {
            linkEvilFolder(this);
            const zip = archive([{ name: "evil/sub/" }]);

            expect(() => zip.extractAllTo(root, true)).to.throw(/file in the way/);
            expect(outsideContent()).to.deep.equal([]);
        });

        it("refuses to create a file through a dangling symlink inside the target", function () {
            const victim = pth.join(outside, "created.txt");
            link(this, victim, pth.join(root, "created.txt"), "file");
            const zip = archive([{ name: "created.txt", content: "pwned" }]);

            // no overwrite: the dangling link is not seen as an existing file
            expect(() => zip.extractAllTo(root, false)).to.throw(/file in the way/);
            expect(fs.existsSync(victim)).to.equal(false);
        });

        it("refuses to overwrite a file outside the target through a symlink", function () {
            const victim = pth.join(outside, "secret.txt");
            fs.writeFileSync(victim, "original");
            link(this, victim, pth.join(root, "secret.txt"), "file");
            const zip = archive([{ name: "secret.txt", content: "pwned" }]);

            expect(() => zip.extractAllTo(root, true)).to.throw(/file in the way/);
            expect(fs.readFileSync(victim, "utf8")).to.equal("original");
        });
    });

    describe(".extractEntryTo()", function () {
        it("refuses to write a single file through a symlinked folder inside the target", function () {
            linkEvilFolder(this);
            const zip = archive([{ name: "evil/pwned.txt", content: "pwned" }]);

            expect(() => zip.extractEntryTo("evil/pwned.txt", root, true, true)).to.throw(/file in the way/);
            expect(outsideContent()).to.deep.equal([]);
        });

        it("refuses to write through a symlinked folder named by outFileName", function () {
            linkEvilFolder(this);
            const zip = archive([{ name: "file.txt", content: "pwned" }]);

            expect(() => zip.extractEntryTo("file.txt", root, false, true, false, "evil/renamed.txt")).to.throw(/file in the way/);
            expect(outsideContent()).to.deep.equal([]);
        });

        it("refuses to write folder children through a symlinked folder inside the target", function () {
            linkEvilFolder(this);
            const zip = archive([{ name: "evil/" }, { name: "evil/pwned.txt", content: "pwned" }]);

            expect(() => zip.extractEntryTo("evil/", root, true, true)).to.throw(/file in the way/);
            expect(outsideContent()).to.deep.equal([]);
        });
    });

    describe(".extractAllToAsync()", function () {
        it("refuses to write a file through a symlinked folder inside the target", function () {
            linkEvilFolder(this);
            const zip = archive([{ name: "evil/pwned.txt", content: "pwned" }]);

            return zip.extractAllToAsync(root, true).then(
                function () {
                    throw new Error("extraction through a symlink must fail");
                },
                function (err) {
                    expect(err.message).to.match(/file in the way/);
                    expect(outsideContent()).to.deep.equal([]);
                }
            );
        });

        it("refuses to create a folder through a symlinked folder inside the target", function () {
            linkEvilFolder(this);
            const zip = archive([{ name: "evil/sub/" }]);

            return zip.extractAllToAsync(root, true).then(
                function () {
                    throw new Error("extraction through a symlink must fail");
                },
                function (err) {
                    expect(err.message).to.match(/Unable to create folder/);
                    expect(outsideContent()).to.deep.equal([]);
                }
            );
        });
    });

    describe("legitimate extraction", function () {
        it("still extracts into a target folder that is itself a symlink", function () {
            const linkedRoot = pth.join(base, "linked-root");
            link(this, root, linkedRoot, DIR_LINK);
            const zip = archive([{ name: "sub/" }, { name: "sub/file.txt", content: "content" }, { name: "top.txt", content: "top" }]);

            zip.extractAllTo(linkedRoot, true);
            expect(fs.readFileSync(pth.join(root, "sub", "file.txt"), "utf8")).to.equal("content");
            expect(fs.readFileSync(pth.join(root, "top.txt"), "utf8")).to.equal("top");

            zip.extractEntryTo("top.txt", linkedRoot, false, true, false, "renamed.txt");
            expect(fs.readFileSync(pth.join(root, "renamed.txt"), "utf8")).to.equal("top");

            return zip.extractAllToAsync(pth.join(linkedRoot, "async"), true).then(function () {
                expect(fs.readFileSync(pth.join(root, "async", "sub", "file.txt"), "utf8")).to.equal("content");
            });
        });

        it("still overwrites regular files and reuses regular folders inside the target", function () {
            fs.mkdirSync(pth.join(root, "sub"));
            fs.writeFileSync(pth.join(root, "sub", "file.txt"), "old");
            const zip = archive([{ name: "sub/file.txt", content: "new" }]);

            zip.extractAllTo(root, true);
            expect(fs.readFileSync(pth.join(root, "sub", "file.txt"), "utf8")).to.equal("new");
        });
    });

    describe("Utils.assertPathSafe", function () {
        it("only rejects symlinks strictly below the root", function () {
            linkEvilFolder(this);
            const utils = new Utils();

            // the root itself and paths that do not exist yet are fine
            expect(() => utils.assertPathSafe(root, root)).to.not.throw();
            expect(() => utils.assertPathSafe(root, pth.join(root, "a", "b", "c.txt"))).to.not.throw();
            // a symlinked component below the root is rejected wherever it sits in the path
            expect(() => utils.assertPathSafe(root, pth.join(root, "evil"))).to.throw(/file in the way/);
            expect(() => utils.assertPathSafe(root, pth.join(root, "evil", "x", "y.txt"))).to.throw(/file in the way/);
            // a root that is itself a symlink is the caller's own choice
            expect(() => utils.assertPathSafe(pth.join(root, "evil"), pth.join(root, "evil", "x.txt"))).to.not.throw();
            // paths outside of the root are left to sanitize()
            expect(() => utils.assertPathSafe(root, pth.join(outside, "x.txt"))).to.not.throw();
        });

        it("is a no-op for a custom fs without lstatSync", function () {
            linkEvilFolder(this);
            const utils = new Utils({ fs: { statSync: fs.statSync } });

            expect(() => utils.assertPathSafe(root, pth.join(root, "evil", "x.txt"))).to.not.throw();
        });
    });
});
