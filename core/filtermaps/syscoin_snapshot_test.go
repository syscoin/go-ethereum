// Copyright 2025 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

package filtermaps

import "testing"

// SYSCOIN: A catch-up batch can advance the block delimiter thousands of times
// without adding a single log. Those blocks still need distinct rewind points.
func TestSyscoinSnapshotRowsAcrossEmptyBlocks(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()

	ts.chain.addBlocks(1, 1, 1, 0, false)
	ts.chain.addBlocks(2, 1, 0, 0, false)
	ts.chain.addBlocks(1, 1, 1, 0, false)
	ts.chain.addBlocks(2, 1, 0, 0, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()

	var previous *renderedMap
	for height := uint64(1); height <= 6; height++ {
		snapshot, ok := ts.fm.renderSnapshots.Get(height)
		if !ok || snapshot.lastBlock != height || snapshot.lastBlockId != ts.chain.GetCanonicalHash(height) {
			t.Fatalf("missing snapshot for block %d", height)
		}
		count := 0
		for _, row := range snapshot.filterMap {
			count += len(row)
		}
		want := 1
		if height >= 4 {
			want++
		}
		if count != want {
			t.Fatalf("block %d has %d indexed values, want %d", height, count, want)
		}
		if previous != nil {
			if snapshot.headDelimiter <= previous.headDelimiter || len(snapshot.blockLvPtrs) != len(previous.blockLvPtrs)+1 {
				t.Fatalf("block %d did not advance independently", height)
			}
			shared := &snapshot.filterMap[0] == &previous.filterMap[0]
			if shared != (height != 4) {
				t.Fatalf("unexpected sharing of snapshot rows at block %d", height)
			}
		}
		previous = snapshot
	}
	original := ts.chain.getCanonicalChain()
	ts.storeDbHash("original")
	ts.chain.setHead(2)
	ts.fm.WaitIdle()
	ts.chain.addBlocks(4, 1, 1, 0, false)
	ts.fm.WaitIdle()
	ts.storeDbHash("fork")
	ts.chain.setCanonicalChain(original)
	ts.fm.WaitIdle()
	ts.checkDbHash("original")
}
