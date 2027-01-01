// Whether what was read of a table is all of it. This is the one place where that is decided, and it is decided by what is proven: an answer
// that is not known to be whole says so, and why. What the page promises and what was read are kept apart from it: `rows` is what was
// read, `total_rows` and `paging` what the page tells, `gaps` and `rows_known_by` how sure the rows themselves are.

/** Whether a table has rows on other pages than the one that is shown, or a control that brings more. */
export const otherPages=paging=>paging?.kind==="more"||paging?.kind==="unclear"||
 paging?.kind==="pager"&&(paging.shown?paging.shown[0]>1||paging.total===undefined||paging.shown[1]<paging.total:!paging.last_page);

const elsewhere=paging=>otherPages(paging)?[{pager:"other_pages",more:"more_to_load",unclear:"paging_unclear"}[paging.kind]]:[];
const verdict=why=>{const found=[...new Set(why.filter(Boolean))];return found.length?{complete:false,incomplete_because:found}:{complete:true};};

/** Of a table as it stands in the page. `left` is that rows of it were read and not given yet, `end_unseen` that it may go on when it is
 *  scrolled to its end, `came` that it did, `fetching` that the page was still asking for more when that was looked at. */
export const standingExtent=({paging,virtualized=false,left=false,incomplete=null,unread=0,end_unseen=false,came=false,fetching=false,missed=false})=>verdict([
 incomplete,unread&&"frame_unreadable",left&&"rows_left",virtualized&&"rows_not_drawn",missed&&"rows_left",came&&"rows_came",fetching&&"still_fetching",
 end_unseen&&"end_not_seen",...elsewhere(paging)]);

/** Of a table that was read while it was scrolled. `ended` is that its end was reached and nothing more came there, `bottom` that it stood
 *  at its end when the reading stopped. `moving` is that the words of its pager told what was in view, and no page. */
export function scrolledExtent({paging,total,records,lines,ended,gaps,pending,unsure,more,moving,stopped,bottom=false}){
 const paged=!moving&&otherPages(paging);
 // The number a table gives of itself can count the lines at its foot; the one of a pager counts records.
 const enough=total===undefined||records>=total||paging?.kind!=="pager"&&lines>=total;
 // A number that fits makes up for a gap. It can be the number of what the page has loaded so far, so the end was reached as well.
 const sure=ended&&!gaps||(ended||bottom)&&total!==undefined&&records>=total;
 return {...verdict([more&&"rows_left",unsure&&"rows_moved",pending&&"still_fetching",!sure&&!more&&(stopped??(gaps?"rows_passed_over":"end_not_seen")),
  !enough&&!more&&!paged&&"fewer_than_told",...paged?elsewhere(paging):[]]),
  // One page of several, and all of it was read.
  page_read:paged&&!more&&ended&&!gaps&&!pending&&!unsure&&(!paging.shown||records>=paging.shown[1]-paging.shown[0]+1)};
}

/** Of a table without a row on a page that is still being filled: what was decided of the table alone is no longer said. */
export const stillFilling=({incomplete_because=[]})=>verdict([...incomplete_because,"still_fetching"]);
