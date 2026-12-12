use alloc::collections::BTreeMap;
use bootloader_api::info::{MemoryRegionKind, MemoryRegions};
use spin::Mutex;
use x86_64::instructions::tlb;
use x86_64::registers::control::Cr3;
use x86_64::structures::paging::{
    FrameAllocator, OffsetPageTable, PageTable, PageTableFlags, PhysFrame, Size4KiB,
};
use x86_64::{PhysAddr, VirtAddr};

pub const COW_FLAG: PageTableFlags = PageTableFlags::BIT_9;
pub const SHARED_FLAG: PageTableFlags = PageTableFlags::BIT_10;

static FRAME_REFS: Mutex<BTreeMap<u64, usize>> = Mutex::new(BTreeMap::new());

pub unsafe fn init(physical_memory_offset: VirtAddr) -> OffsetPageTable<'static> {
    let level_4_table = active_level_4_table(physical_memory_offset);
    OffsetPageTable::new(level_4_table, physical_memory_offset)
}

unsafe fn active_level_4_table(physical_memory_offset: VirtAddr) -> &'static mut PageTable {
    let (level_4_table_frame, _) = Cr3::read();
    let phys = level_4_table_frame.start_address();
    let virt = physical_memory_offset + phys.as_u64();
    let page_table_ptr: *mut PageTable = virt.as_mut_ptr();
    &mut *page_table_ptr
}

#[inline]
unsafe fn table_at<'a>(phys_mem_offset: VirtAddr, phys: PhysAddr) -> &'a mut PageTable {
    let virt = phys_mem_offset + phys.as_u64();
    unsafe { &mut *virt.as_mut_ptr::<PageTable>() }
}

pub fn inc_frame_ref(phys: u64) {
    let mut refs = FRAME_REFS.lock();
    let e = refs.entry(phys).or_insert(1);
    *e += 1;
}

pub fn dec_frame_ref(phys: u64) -> usize {
    let mut refs = FRAME_REFS.lock();
    if let Some(cnt) = refs.get_mut(&phys) {
        if *cnt > 1 {
            *cnt -= 1;
            return *cnt;
        }
        refs.remove(&phys);
    }
    0
}

pub fn frame_ref_count(phys: u64) -> usize {
    FRAME_REFS.lock().get(&phys).copied().unwrap_or(1)
}

pub fn new_empty_user_address_space(
    src_cr3_phys: u64,
    frame_allocator: &mut BootInfoFrameAllocator,
    phys_mem_offset: VirtAddr,
) -> Result<u64, &'static str> {
    let new_l4_frame = frame_allocator
        .allocate_frame()
        .ok_or("out of frames for new L4")?;
    let new_pdpt_frame = frame_allocator
        .allocate_frame()
        .ok_or("out of frames for new PDPT")?;

    unsafe {
        let src_l4 = table_at(phys_mem_offset, PhysAddr::new(src_cr3_phys));
        let dst_l4 = table_at(phys_mem_offset, new_l4_frame.start_address());
        *dst_l4 = src_l4.clone();

        let dst_pdpt = table_at(phys_mem_offset, new_pdpt_frame.start_address());
        dst_pdpt.zero();

        let l4_flags =
            PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::USER_ACCESSIBLE;
        dst_l4[0].set_frame(new_pdpt_frame, l4_flags);
    }

    Ok(new_l4_frame.start_address().as_u64())
}

pub fn clone_user_address_space(
    src_cr3_phys: u64,
    frame_allocator: &mut BootInfoFrameAllocator,
    phys_mem_offset: VirtAddr,
) -> Result<u64, &'static str> {
    let new_l4_frame = frame_allocator
        .allocate_frame()
        .ok_or("out of frames for cloned L4")?;
    let new_pdpt_frame = frame_allocator
        .allocate_frame()
        .ok_or("out of frames for cloned PDPT")?;

    unsafe {
        let src_l4 = table_at(phys_mem_offset, PhysAddr::new(src_cr3_phys));
        let dst_l4 = table_at(phys_mem_offset, new_l4_frame.start_address());
        *dst_l4 = src_l4.clone();

        let dst_pdpt = table_at(phys_mem_offset, new_pdpt_frame.start_address());
        dst_pdpt.zero();

        if src_l4[0].flags().contains(PageTableFlags::PRESENT) {
            let src_pdpt = table_at(phys_mem_offset, src_l4[0].addr());
            for i_pdpt in 0..512 {
                let pdpt_e = &src_pdpt[i_pdpt];
                if !pdpt_e.flags().contains(PageTableFlags::PRESENT) {
                    continue;
                }
                if pdpt_e.flags().contains(PageTableFlags::HUGE_PAGE)
                    || !pdpt_e.flags().contains(PageTableFlags::USER_ACCESSIBLE)
                {
                    dst_pdpt[i_pdpt] = pdpt_e.clone();
                    continue;
                }

                let new_pd_frame = frame_allocator
                    .allocate_frame()
                    .ok_or("out of frames for cloned PD")?;
                let src_pd = table_at(phys_mem_offset, pdpt_e.addr());
                let dst_pd = table_at(phys_mem_offset, new_pd_frame.start_address());
                dst_pd.zero();

                for i_pd in 0..512 {
                    let pd_e = &src_pd[i_pd];
                    if !pd_e.flags().contains(PageTableFlags::PRESENT) {
                        continue;
                    }
                    if pd_e.flags().contains(PageTableFlags::HUGE_PAGE)
                        || !pd_e.flags().contains(PageTableFlags::USER_ACCESSIBLE)
                    {
                        dst_pd[i_pd] = pd_e.clone();
                        continue;
                    }

                    let new_pt_frame = frame_allocator
                        .allocate_frame()
                        .ok_or("out of frames for cloned PT")?;
                    let src_pt = table_at(phys_mem_offset, pd_e.addr());
                    let dst_pt = table_at(phys_mem_offset, new_pt_frame.start_address());
                    dst_pt.zero();

                    for i_pt in 0..512 {
                        let pt_e = &mut src_pt[i_pt];
                        let flags = pt_e.flags();
                        if !flags.contains(PageTableFlags::PRESENT) {
                            continue;
                        }
                        if flags.contains(PageTableFlags::USER_ACCESSIBLE) {
                            let phys = pt_e.addr().as_u64();
                            if flags.contains(PageTableFlags::WRITABLE)
                                && !flags.contains(SHARED_FLAG)
                            {
                                let cow_flags = (flags & !PageTableFlags::WRITABLE) | COW_FLAG;
                                pt_e.set_flags(cow_flags);
                                dst_pt[i_pt].set_addr(pt_e.addr(), cow_flags);
                            } else {
                                dst_pt[i_pt] = pt_e.clone();
                            }
                            inc_frame_ref(phys);
                        } else {
                            dst_pt[i_pt] = pt_e.clone();
                        }
                    }

                    dst_pd[i_pd].set_frame(new_pt_frame, pd_e.flags());
                }

                dst_pdpt[i_pdpt].set_frame(new_pd_frame, pdpt_e.flags());
            }
            dst_l4[0].set_frame(new_pdpt_frame, src_l4[0].flags());
        }
    }

    // Flush current TLB so parent sees newly write-protected CoW pages
    let (cur_cr3, cr3_flags) = Cr3::read();
    unsafe { Cr3::write(cur_cr3, cr3_flags) };

    Ok(new_l4_frame.start_address().as_u64())
}

pub fn handle_cow_page_fault(
    fault_addr: u64,
    frame_allocator: &mut BootInfoFrameAllocator,
    phys_mem_offset: VirtAddr,
) -> bool {
    let page_addr = fault_addr & !4095;
    let l4_idx = ((page_addr >> 39) & 0x1FF) as usize;
    let l3_idx = ((page_addr >> 30) & 0x1FF) as usize;
    let l2_idx = ((page_addr >> 21) & 0x1FF) as usize;
    let l1_idx = ((page_addr >> 12) & 0x1FF) as usize;

    unsafe {
        let l4 = active_level_4_table(phys_mem_offset);
        if !l4[l4_idx].flags().contains(PageTableFlags::PRESENT) {
            return false;
        }
        let l3 = table_at(phys_mem_offset, l4[l4_idx].addr());
        if !l3[l3_idx].flags().contains(PageTableFlags::PRESENT)
            || l3[l3_idx].flags().contains(PageTableFlags::HUGE_PAGE)
        {
            return false;
        }
        let l2 = table_at(phys_mem_offset, l3[l3_idx].addr());
        if !l2[l2_idx].flags().contains(PageTableFlags::PRESENT)
            || l2[l2_idx].flags().contains(PageTableFlags::HUGE_PAGE)
        {
            return false;
        }
        let l1 = table_at(phys_mem_offset, l2[l2_idx].addr());
        let pte = &mut l1[l1_idx];
        let flags = pte.flags();
        if !flags.contains(PageTableFlags::PRESENT) || !flags.contains(COW_FLAG) {
            return false;
        }

        let old_phys = pte.addr().as_u64();
        let new_flags = (flags & !COW_FLAG) | PageTableFlags::WRITABLE;
        if frame_ref_count(old_phys) <= 1 {
            pte.set_flags(new_flags);
        } else {
            let Some(new_frame) = frame_allocator.allocate_frame() else {
                return false;
            };
            let src = (phys_mem_offset + old_phys).as_ptr::<u8>();
            let dst = (phys_mem_offset + new_frame.start_address().as_u64()).as_mut_ptr::<u8>();
            core::ptr::copy_nonoverlapping(src, dst, 4096);
            dec_frame_ref(old_phys);
            pte.set_frame(new_frame, new_flags);
        }
        tlb::flush(VirtAddr::new(page_addr));
        true
    }
}

const MIN_ALLOC_PHYS_ADDR: u64 = 0x10_0000;

pub struct BootInfoFrameAllocator {
    memory_regions: &'static MemoryRegions,
    region_idx: usize,
    next_addr: u64,
    allocated: usize,
}

impl BootInfoFrameAllocator {
    pub unsafe fn init(memory_regions: &'static MemoryRegions) -> Self {
        Self {
            memory_regions,
            region_idx: 0,
            next_addr: 0,
            allocated: 0,
        }
    }

    pub fn usable_bytes(&self) -> u64 {
        self.memory_regions
            .iter()
            .filter(|r| r.kind == MemoryRegionKind::Usable)
            .map(|r| r.end.saturating_sub(r.start))
            .sum()
    }

    pub fn allocated_frames(&self) -> usize {
        self.allocated
    }
}

unsafe impl FrameAllocator<Size4KiB> for BootInfoFrameAllocator {
    fn allocate_frame(&mut self) -> Option<PhysFrame> {
        while self.region_idx < self.memory_regions.len() {
            let region = &self.memory_regions[self.region_idx];
            if region.kind != MemoryRegionKind::Usable {
                self.region_idx += 1;
                self.next_addr = 0;
                continue;
            }
            let min_start = ((region.start + 4095) & !4095).max(MIN_ALLOC_PHYS_ADDR);
            if self.next_addr < min_start {
                self.next_addr = min_start;
            }
            if self.next_addr + 4096 <= region.end {
                let addr = self.next_addr;
                self.next_addr += 4096;
                self.allocated += 1;
                return Some(PhysFrame::containing_address(PhysAddr::new(addr)));
            }
            self.region_idx += 1;
            self.next_addr = 0;
        }
        None
    }
}
