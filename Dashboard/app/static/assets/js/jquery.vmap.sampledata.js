
var xhReq = new XMLHttpRequest();
	xhReq.open("GET", '/api/v1/mongo/country', false);
	xhReq.send(null);
	var sample_data = JSON.parse(xhReq.responseText);
