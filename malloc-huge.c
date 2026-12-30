#include "malloc-huge.h"
#include "miner.h"

#define HUGEPAGE_SIZE_2M  (2 * 1024 * 1024)

void *malloc_hugepages( size_t size )
{
#if !(defined(MAP_HUGETLB) && defined(MAP_ANON))
//   applog( LOG_WARNING, "Huge pages not available",size);
   return NULL;
#else

   if ( size < HUGEPAGE_MIN_ALLOC )
   {
//	   applog( LOG_WARNING, "Block too small for huge pages: %lu bytes",size);
	   return NULL;
   }

   const size_t hugepage_mask = (size_t)HUGEPAGE_SIZE_2M - 1;
   void *p = NULL;
   int flags =
   #ifdef MAP_NOCORE
                MAP_NOCORE |
   #endif
		          MAP_HUGETLB | MAP_ANON | MAP_PRIVATE;

   // round size up to next page boundary
   size = ( size + hugepage_mask ) & (~hugepage_mask);
   
   p = mmap( NULL, size, PROT_READ | PROT_WRITE, flags, -1, 0 );
   if ( p == MAP_FAILED )
      p = NULL;
   return p;
#endif
}

void *malloc_transparent_hugepages( size_t size )
{
#if defined(__linux__) && defined(MADV_HUGEPAGE) && defined(MAP_HUGETLB)
   const size_t hugepage_mask = (size_t)HUGEPAGE_SIZE_2M - 1;
   if ( size < HUGEPAGE_SIZE_2M ) return NULL;
   size = ( size + hugepage_mask ) & (~hugepage_mask);

   // Only 2 MiB aligned ranges qualify: map one page more, unmap the excess.
   uint8_t *base = mmap( NULL, size + HUGEPAGE_SIZE_2M, PROT_READ | PROT_WRITE,
                         MAP_ANON | MAP_PRIVATE, -1, 0 );
   if ( base == MAP_FAILED ) return NULL;
   const size_t head = -(uintptr_t)base & hugepage_mask;
   uint8_t *p = base + head;
   if ( head ) munmap( base, head );
   munmap( p + size, HUGEPAGE_SIZE_2M - head );

   if ( madvise( p, size, MADV_HUGEPAGE ) )
   {
      munmap( p, size );
      return NULL;
   }
   return p;
#else
   (void)size;
   return NULL;
#endif
}

void free_hugepages( void *p, size_t size )
{
#if !(defined(MAP_HUGETLB) && defined(MAP_ANON))
   (void)p; (void)size;
#else
   const size_t hugepage_mask = (size_t)HUGEPAGE_SIZE_2M - 1;
   if ( !p ) return;
   // Same rounding as the allocation, or munmap leaves a tail mapped.
   munmap( p, ( size + hugepage_mask ) & (~hugepage_mask) );
#endif
}

