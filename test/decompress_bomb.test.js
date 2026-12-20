"use strict";

const { expect } = require("chai");
const Zip = require("../adm-zip");

// Regression test for CVE-2026-39244:
// adm-zip allocated the entry output buffer from the attacker-declared
// uncompressed size (central-directory / local-header size field) before any
// validation. A tiny crafted archive could declare a ~4 GB size and force a
// matching Buffer.alloc, OOM-killing the process. The allocation must be bound
// by the data actually present in the archive, not by the declared size.

const u16 = (n) => {
    const b = Buffer.alloc(2);
    b.writeUInt16LE(n >>> 0);
    return b;
};
const u32 = (n) => {
    const b = Buffer.alloc(4);
    b.writeUInt32LE(n >>> 0);
    return b;
};

// Build a single-entry zip that declares `declaredSize` uncompressed bytes while
// only carrying `content` bytes of (crc-invalid) payload.
function craftBomb(declaredSize, method, content) {
    const name = Buffer.from("a");
    const crc = 0; // deliberately wrong: alloc used to happen before the crc check
    const lfh = Buffer.concat([
        u32(0x04034b50),
        u16(20),
        u16(0),
        u16(method),
        u16(0),
        u16(0),
        u32(crc),
        u32(content.length),
        u32(declaredSize),
        u16(name.length),
        u16(0),
        name,
        content
    ]);
    const cd = Buffer.concat([
        u32(0x02014b50),
        u16(20),
        u16(20),
        u16(0),
        u16(method),
        u16(0),
        u16(0),
        u32(crc),
        u32(content.length),
        u32(declaredSize),
        u16(name.length),
        u16(0),
        u16(0),
        u16(0),
        u16(0),
        u32(0),
        u32(0),
        name
    ]);
    const eocd = Buffer.concat([u32(0x06054b50), u16(0), u16(0), u16(1), u16(1), u32(cd.length), u32(lfh.length), u16(0)]);
    return Buffer.concat([lfh, cd, eocd]);
}

describe("decompression bomb (declared size) - CVE-2026-39244", () => {
    const DECLARED = 3 * 1024 * 1024 * 1024; // ~3 GB, far above any plausible RSS budget

    it("does not allocate the declared size for a STORED entry", () => {
        const zip = new Zip(craftBomb(DECLARED, 0 /* STORED */, Buffer.from("A")));
        const before = process.memoryUsage().rss;
        // invalid crc -> must throw, but crucially without committing gigabytes
        expect(() => zip.getEntries()[0].getData()).to.throw(/CRC32/);
        const grewMB = (process.memoryUsage().rss - before) / (1024 * 1024);
        expect(grewMB, "RSS growth must stay bounded by real data, not declared size").to.be.below(256);
    });

    it("does not allocate the declared size for a DEFLATED entry", () => {
        const zip = new Zip(craftBomb(DECLARED, 8 /* DEFLATED */, Buffer.from([0x00])));
        const before = process.memoryUsage().rss;
        // bogus deflate stream / crc -> must throw without a huge eager allocation
        expect(() => zip.getEntries()[0].getData()).to.throw();
        const grewMB = (process.memoryUsage().rss - before) / (1024 * 1024);
        expect(grewMB, "RSS growth must stay bounded by real data, not declared size").to.be.below(256);
    });

    it("still reads a legitimate STORED entry", () => {
        const zip = new Zip();
        zip.addFile("s.bin", Buffer.from([1, 2, 3, 4, 5]));
        const round = new Zip(zip.toBuffer());
        expect([...round.readFile("s.bin")]).to.eql([1, 2, 3, 4, 5]);
    });

    it("still reads a legitimate DEFLATED entry", () => {
        const zip = new Zip();
        const payload = Buffer.from("hello world ".repeat(5000));
        zip.addFile("d.txt", payload);
        const round = new Zip(zip.toBuffer());
        expect(round.readFile("d.txt").equals(payload)).to.equal(true);
    });
});

// Regression test for GHSA-8238-w5pm-2374 (reported together with CVE-2026-39244):
// the async inflater never registered an "error" listener on its zlib stream, so
// a corrupted DEFLATE payload (Z_DATA_ERROR) was re-thrown by Node as an uncaught
// exception on a later tick and killed the whole process. Every async reader must
// instead hand the error to its callback.
describe("async inflate stream errors - CVE-2026-39244 / GHSA-8238-w5pm-2374", () => {
    const os = require("os");
    const pth = require("path");
    const fs = require("fs");
    const rimraf = require("rimraf");

    // 0xff starts a final block of the reserved type 3 -> Z_DATA_ERROR ("invalid block type")
    const corrupt = () => new Zip(craftBomb(10, 8 /* DEFLATED */, Buffer.from([0xff, 0xff, 0xff, 0xff])));

    // PoC shape from the advisory: an archive written by adm-zip itself whose
    // compressed bytes are clobbered while sizes, offsets and the crc stay intact.
    const clobbered = () => {
        const zip = new Zip();
        zip.addFile("lorem.txt", Buffer.from("lorem ipsum dolor sit amet ".repeat(1000)));
        const buf = zip.toBuffer();
        const dataStart = 30 + buf.readUInt16LE(26) + buf.readUInt16LE(28);
        const compressedSize = buf.readUInt32LE(18);
        buf.fill(0xff, dataStart, dataStart + compressedSize);
        return new Zip(buf);
    };

    // asserts the async read reported the stream failure and returned no data
    const expectStreamError = (done) => (data, err) => {
        try {
            expect(err, "async inflate must report the stream error").to.be.an("error");
            expect(data.length).to.equal(0);
            done();
        } catch (e) {
            done(e);
        }
    };

    it("getDataAsync reports a malformed deflate stream instead of crashing", (done) => {
        corrupt().getEntries()[0].getDataAsync(expectStreamError(done));
    });

    it("getDataAsync reports clobbered compressed data with intact headers instead of crashing", (done) => {
        clobbered().getEntries()[0].getDataAsync(expectStreamError(done));
    });

    it("readFileAsync reports a malformed deflate stream instead of crashing", (done) => {
        corrupt().readFileAsync("a", expectStreamError(done));
    });

    it("readAsTextAsync reports a malformed deflate stream instead of crashing", (done) => {
        clobbered().readAsTextAsync("lorem.txt", expectStreamError(done));
    });

    it("extractAllToAsync reports a malformed deflate stream instead of crashing", (done) => {
        const target = pth.join(os.tmpdir(), "adm-zip-ghsa-8238-" + process.pid);
        corrupt().extractAllToAsync(target, true, false, (err) => {
            try {
                expect(err, "extractAllToAsync must report the stream error").to.be.an("error");
                expect(fs.existsSync(pth.join(target, "a"))).to.equal(false);
                done();
            } catch (e) {
                done(e);
            } finally {
                rimraf.sync(target);
            }
        });
    });

    it("still reads a legitimate DEFLATED entry asynchronously", (done) => {
        const zip = new Zip();
        const text = Buffer.from("hello world ".repeat(5000));
        zip.addFile("d.txt", text);
        new Zip(zip.toBuffer()).readFileAsync("d.txt", (data, err) => {
            try {
                expect(err).to.equal(undefined);
                expect(data.equals(text)).to.equal(true);
                done();
            } catch (e) {
                done(e);
            }
        });
    });
});

// Regression test for GHSA-c6fg-446q-cg94: the synchronous inflater is bounded by
// zlib's maxOutputLength, but the streaming inflater behind getDataAsync() (and
// every async reader built on it) ignores that option, so a tiny archive whose
// header declares a 1-byte entry could still be inflated without limit. A declared
// size of 0 must not disable the cap either (GHSA-rcw4-f5rp-g42v).
describe("async decompression bomb (declared size bypass) - GHSA-c6fg-446q-cg94", function () {
    this.timeout(30000);

    const os = require("os");
    const pth = require("path");
    const fs = require("fs");
    const zlib = require("zlib");
    const rimraf = require("rimraf");
    const nodeMajor = +process.versions.node.split(".")[0];

    const REAL_SIZE = 16 * 1024 * 1024; // highly compressible payload, far larger than declared
    let archive;

    before(() => {
        const zip = new Zip();
        zip.addFile("bomb.bin", Buffer.alloc(REAL_SIZE, 0x41));
        archive = zip.toBuffer();
    });

    // PoC shape from the advisory: an archive written by adm-zip itself whose declared
    // uncompressed size is patched in both the local (offset 22) and central (offset 24)
    // headers. The crc stays valid for the real payload, so only a size cap rejects it.
    const bomb = (declaredSize) => {
        const buf = Buffer.from(archive);
        const cenOffset = buf.readUInt32LE(buf.length - 22 + 16); // END header: offset of first CEN
        buf.writeUInt32LE(declaredSize, 22);
        buf.writeUInt32LE(declaredSize, cenOffset + 24);
        return new Zip(buf);
    };

    // asserts the async read was refused for exceeding the declared size and returned no data
    const expectCapped = (done) => (data, err) => {
        try {
            expect(err, "async inflate must enforce the declared size").to.be.an("error");
            expect(err.message).to.match(/exceeds the declared uncompressed size/);
            expect(data.length).to.equal(0);
            done();
        } catch (e) {
            done(e);
        }
    };

    it("getDataAsync rejects an entry that inflates past its declared size", (done) => {
        bomb(1).getEntries()[0].getDataAsync(expectCapped(done));
    });

    it("getDataAsync rejects a bomb that declares an uncompressed size of 0", (done) => {
        bomb(0).getEntries()[0].getDataAsync(expectCapped(done));
    });

    it("readFileAsync rejects an entry that inflates past its declared size", (done) => {
        bomb(1).readFileAsync("bomb.bin", expectCapped(done));
    });

    it("readAsTextAsync rejects an entry that inflates past its declared size", (done) => {
        bomb(1).readAsTextAsync("bomb.bin", expectCapped(done));
    });

    it("extractAllToAsync rejects an entry that inflates past its declared size", (done) => {
        const target = pth.join(os.tmpdir(), "adm-zip-ghsa-c6fg-" + process.pid);
        bomb(1).extractAllToAsync(target, true, false, (err) => {
            try {
                expect(err, "extractAllToAsync must enforce the declared size").to.be.an("error");
                expect(err.message).to.match(/exceeds the declared uncompressed size/);
                expect(fs.existsSync(pth.join(target, "bomb.bin"))).to.equal(false);
                done();
            } catch (e) {
                done(e);
            } finally {
                rimraf.sync(target);
            }
        });
    });

    it("getData rejects a bomb that declares an uncompressed size of 0", function () {
        // zlib only honours maxOutputLength from Node 15; older runtimes have no sync cap at all
        if (nodeMajor < 15) this.skip();
        expect(() => bomb(0).getEntries()[0].getData()).to.throw();
    });

    it("still reads an entry whose output exactly matches its declared size", (done) => {
        new Zip(archive).getEntries()[0].getDataAsync((data, err) => {
            try {
                expect(err).to.equal(undefined);
                expect(data.length).to.equal(REAL_SIZE);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("still reads a genuinely empty DEFLATED entry declaring size 0", (done) => {
        // crc32 of an empty buffer is 0, which is what craftBomb writes
        const zip = new Zip(craftBomb(0, 8 /* DEFLATED */, zlib.deflateRawSync(Buffer.alloc(0))));
        expect(zip.getEntries()[0].getData().length).to.equal(0);
        zip.getEntries()[0].getDataAsync((data, err) => {
            try {
                expect(err).to.equal(undefined);
                expect(data.length).to.equal(0);
                done();
            } catch (e) {
                done(e);
            }
        });
    });
});
